// C emitter: one self-contained C11 file per program. The runtime that
// Basic needs (print, checked arithmetic, bounds and cast checks) is written
// into the file, so the output builds with any C compiler and no Coax
// install: Xcode, Emscripten and plain cc treat it like any other C source.
//
// Runtime operands are evaluated left to right (spec §7.3): when an operand
// list has a call and another operand that could trap or call, the operands
// are stored in temporaries first, in source order, inside one C comma
// expression. Short-circuit operators and ifx keep C's own ordering.
#include "coax.h"

#include <cmath>
#include <algorithm>
#include <unordered_map>
#include <unordered_set>
#include <string_view>
#include <functional>
#include <map>
#include <set>
#include <filesystem>

namespace coax {

static const char *STRICT_MATH_SEED =
#include "../bootstrap/strict-math.inc"
;
static const char *TRANSACTION_SEED =
#include "../bootstrap/transaction-runtime.inc"
;

static std::string parallel_for_runtime(bool freestanding = false) {
  if (freestanding) {
    return R"COAXPF(
static void coax_pf_run(void (*fn)(const void *, int64_t, int64_t), const void *ctx, int64_t n_items, int64_t has_sb, int64_t sb_bytes) {
  (void)has_sb; (void)sb_bytes;
  if (n_items > 0) fn(ctx, 0, n_items);
}
)COAXPF";
  }
  return R"COAXPF(
/* COAX_USES_PARALLEL_FOR */
#if !defined(_WIN32) && !defined(__wasm__)
#include <pthread.h>
#include <limits.h>
#include <unistd.h>
typedef struct { const void *ctx; int64_t wlo; int64_t whi; void (*fn)(const void *, int64_t, int64_t); } coax_pf_task_t;
static void *coax_pf_thread_main(void *arg) {
  const coax_pf_task_t *t = (const coax_pf_task_t *)arg;
  t->fn(t->ctx, t->wlo, t->whi);
  return NULL;
}
static int coax_pf_worker_count(int64_t n_items) {
  if (n_items <= 1) return 1;
  int req = 4;
  const char *env = getenv("COAX_WORKERS");
  if (env && *env) {
    int v = atoi(env);
    if (v >= 1) req = v;
  } else {
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu >= 1) req = ncpu > 8 ? 8 : (int)ncpu;
  }
  if (req > 64) req = 64;
  if ((int64_t)req > n_items) req = (int)n_items;
  return req < 1 ? 1 : req;
}
static void coax_pf_run(void (*fn)(const void *, int64_t, int64_t), const void *ctx, int64_t n_items, int64_t has_sb, int64_t sb_bytes) {
  if (n_items <= 0) return;
  int w_cnt = coax_pf_worker_count(n_items);
  if (w_cnt <= 1 && !has_sb) {
    fn(ctx, 0, n_items);
    return;
  }
  pthread_t tids[64];
  coax_pf_task_t tasks[64];
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  if (has_sb) {
    long pg = sysconf(_SC_PAGESIZE);
    size_t page = (pg > 0) ? (size_t)pg : 4096u;
    size_t need = (size_t)(sb_bytes > 0 ? sb_bytes : 0) + page;
#ifdef PTHREAD_STACK_MIN
    if (need < (size_t)PTHREAD_STACK_MIN) need = (size_t)PTHREAD_STACK_MIN;
#endif
    size_t rem = need % page;
    if (rem != 0) need += (page - rem);
    (void)pthread_attr_setstacksize(&attr, need);
  }
  int64_t base = n_items / w_cnt;
  int64_t rem = n_items % w_cnt;
  int spawned = 0;
  for (int w = 0; w < w_cnt; w++) {
    int64_t wlo = w < rem ? w * base + w : w * base + rem;
    int64_t whi = w < rem ? wlo + base + 1 : wlo + base;
    tasks[w].ctx = ctx;
    tasks[w].wlo = wlo;
    tasks[w].whi = whi;
    tasks[w].fn = fn;
    if (pthread_create(&tids[w], &attr, coax_pf_thread_main, &tasks[w]) != 0) {
      for (int j = 0; j < w; j++) (void)pthread_join(tids[j], NULL);
      pthread_attr_destroy(&attr);
      abort();
    }
    spawned++;
  }
  for (int j = 0; j < spawned; j++) (void)pthread_join(tids[j], NULL);
  pthread_attr_destroy(&attr);
}
#else
static void coax_pf_run(void (*fn)(const void *, int64_t, int64_t), const void *ctx, int64_t n_items, int64_t has_sb, int64_t sb_bytes) {
  (void)has_sb; (void)sb_bytes;
  if (n_items > 0) fn(ctx, 0, n_items);
}
#endif
)COAXPF";
}

static std::string transaction_runtime() {
  std::string s=TRANSACTION_SEED;
  for(const auto &[from,to]:{std::pair{"coax_","coax_txr_"},{"TX_","coax_txr_"},{"COAX_","COAX_TXR_"}}){
    size_t at=0;while((at=s.find(from,at))!=std::string::npos){s.replace(at,strlen(from),to);at+=strlen(to);}
  }
  for(const char *signature:{"_Bool coax_txr_abort(","int64_t coax_txr_bytes(","uint32_t coax_txr_effects(","_Bool coax_txr_copy(","_Bool coax_txr_covers(","_Bool coax_txr_depth("}){
    size_t at=0;std::string needle="\n"+std::string(signature);
    while((at=s.find(needle,at))!=std::string::npos){s.insert(at+1,"static ");at+=8;}
  }
  s+=R"COAXUNDO(
/* The envelope owns allocations and observed addresses. Coax supplies the
   extent checks, before-image copies, restoration and return decision. */
typedef struct coax_tx_before {
  struct coax_tx_before *next; void *address; int64_t bytes; const void *type; _Bool saved;
  unsigned char before[];
} coax_tx_before;
typedef struct { coax_tx_before *head; unsigned depth; } coax_tx_context;
static _Bool coax_tx_save(coax_tx_context *tx, void *address, int64_t count, int64_t width, int line, const void *type) {
  int64_t bytes=coax_txr_bytes(count,width);
  if(bytes<0 || (uint64_t)bytes>SIZE_MAX-sizeof(coax_tx_before))coax_trap("transaction span overflow",line);
  if(!bytes)return 0;
  _Bool covered=0;
  for(coax_tx_before *at=tx->head;at;at=at->next){
    if(type && at->type==type && at->address==address && at->bytes==bytes)return 0;
    if(at->saved && coax_txr_covers((uint64_t)(uintptr_t)at->address,at->bytes,(uint64_t)(uintptr_t)address,bytes))covered=1;
  }
  if(!type && covered)return 0;
  coax_tx_before *entry=(coax_tx_before *)malloc(sizeof(*entry)+(covered?0:(size_t)bytes));
  if(!entry)coax_trap("transaction memory exhausted",line);
  entry->address=address;entry->bytes=bytes;entry->next=tx->head;entry->type=type;entry->saved=!covered;
  if(!covered && !coax_txr_copy((coax_txr_rv_u8){(const uint8_t *)address,bytes},(coax_txr_v_u8){entry->before,bytes}))coax_trap("transaction copy refused",line);
  tx->head=entry;return 1;
}
static void coax_tx_close(coax_tx_context *tx, _Bool rollback) {
  while(tx->head){coax_tx_before *entry=tx->head;tx->head=entry->next;
    if(rollback && entry->saved && !coax_txr_copy((coax_txr_rv_u8){entry->before,entry->bytes},(coax_txr_v_u8){(uint8_t *)entry->address,entry->bytes}))coax_trap("transaction restore refused",0);
    free(entry);
  }
}
)COAXUNDO";
  return s;
}

// Isolate the seed's complete generated runtime from the caller's symbols.
// Every definition is private to this translation unit, including exports.
static std::string strict_math_runtime(bool freestanding = false) {
  std::string s=R"COAXNOTICE(/* Fixed Coax math, derived from fdlibm.
Copyright (C) 1993 by Sun Microsystems, Inc. All rights reserved.
Developed at SunSoft, a Sun Microsystems, Inc. business.
Permission to use, copy, modify, and distribute this software is freely
granted, provided that this notice is preserved. */
)COAXNOTICE";
  if (freestanding) {
    std::string body = STRICT_MATH_SEED;
    size_t start = body.find("/* Types */");
    if (start != std::string::npos) body.erase(0, start);
    for (const auto &[from, to] : {
             std::pair{"COAX_coax_", "COAX_coax_sm_"},
             {"COAX_LAYOUT(", "_Static_assert("},
             {"coax_t_", "coax_sm_t_"},
             {"coax_v_", "coax_sm_v_"},
             {"coax_a66_u64", "coax_sm_a66_u64"},
             {"coax_a69_u64", "coax_sm_a69_u64"},
             {"coax_a3_f64", "coax_sm_a3_f64"},
             {"coax_a6_f64", "coax_sm_a6_f64"},
             {"coax_k0", "coax_sm_k0"},
             {"coax_elem_", "coax_sm_elem_"},
             {"coax_mkview_", "coax_sm_mkview_"},
             {"coax_p_", "coax_sm_p_"},
             {"SM_", "coax_sm_"},
             {"fabs(", "coax_fs_fabs("},
             {"floor(", "coax_fs_floor("},
             {"coax_sm_a69_u64 l_p = ((coax_sm_a69_u64){0});", "coax_sm_a69_u64 l_p; coax_fs_memset(&l_p, 0, sizeof l_p);"},
             {"coax_sm_a3_f64 l_f = ((coax_sm_a3_f64){0});", "coax_sm_a3_f64 l_f; coax_fs_memset(&l_f, 0, sizeof l_f);"},
         }) {
      size_t at = 0;
      while ((at = body.find(from, at)) != std::string::npos) { body.replace(at, strlen(from), to); at += strlen(to); }
    }
    size_t at = 0;
    while ((at = body.find("\ndouble coax_sm_", at)) != std::string::npos) { body.insert(at + 1, "static "); at += 8; }
    s += body;
    for (const char *name : {"sin", "cos", "exp", "log"})
      s += "\nstatic float coax_sm_" + std::string(name) + "f(float x) { return (float)coax_sm_" + name + "((double)x); }\n";
    s += "\nstatic double coax_sm_tan(double x) { return coax_sm_sin(x) / coax_sm_cos(x); }\n";
    s += "static float coax_sm_tanf(float x) { return (float)coax_sm_tan((double)x); }\n";
    s += "static double coax_sm_pow(double x, double y) {\n"
         "  if (y == 0.0 || x == 1.0) return 1.0;\n"
         "  if (x != x || y != y) return __builtin_nan(\"\");\n"
         "  if (x > 0.0) return coax_sm_exp(y * coax_sm_log(x));\n"
         "  if (x == 0.0) return y > 0.0 ? 0.0 : __builtin_inf();\n"
         "  double iy = coax_fs_floor(y);\n"
         "  if (iy != y) return __builtin_nan(\"\");\n"
         "  double r = coax_sm_exp(y * coax_sm_log(-x));\n"
         "  double half = iy * 0.5;\n"
         "  return coax_fs_floor(half) == half ? r : -r;\n"
         "}\n";
    s += "static float coax_sm_powf(float x, float y) { return (float)coax_sm_pow((double)x, (double)y); }\n";
    return s;
  }
  s+=STRICT_MATH_SEED;
  for (const auto &[from,to] : {std::pair{"coax_","coax_sm_"}, {"SM_","coax_sm_"}, {"COAX_","COAX_SM_"}}) {
    size_t at=0;
    while((at=s.find(from,at))!=std::string::npos) {s.replace(at,strlen(from),to);at+=strlen(to);}
  }
  size_t at=0;
  while((at=s.find("\ndouble coax_sm_",at))!=std::string::npos) {s.insert(at+1,"static ");at+=8;}
  for (const char *name : {"sin","cos","exp","log"})
    s += "\nstatic float coax_sm_"+std::string(name)+"f(float x) { return (float)coax_sm_"+name+"((double)x); }\n";
  return s;
}

static const char *FREESTANDING_RUNTIME_HEAD = R"COAXRT(/* Freestanding Coax C11 runtime: ISO C11 freestanding headers only, zero libc. */
#pragma STDC FP_CONTRACT OFF
#if defined(__GNUC__)
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#endif
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

typedef struct { const char *data; int64_t count; } coax_string;
#define COAX_STR(lit, n) ((coax_string){(lit), (n)})
#if defined(__cplusplus)
#define COAX_NORETURN [[noreturn]]
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define COAX_NORETURN _Noreturn
#elif defined(__GNUC__)
#define COAX_NORETURN __attribute__((noreturn))
#else
#define COAX_NORETURN
#endif

extern COAX_NORETURN void coax_os_trap(const char *file, int32_t line, const char *what);
COAX_NORETURN static void coax_trap(const char *what, int32_t line) {
  coax_os_trap(coax_source_path, line, what);
}

static inline int coax_fs_memcmp(const void *a, const void *b, size_t n) {
  const unsigned char *x = (const unsigned char *)a;
  const unsigned char *y = (const unsigned char *)b;
  for (size_t i = 0; i < n; i++) {
    if (x[i] != y[i]) return x[i] < y[i] ? -1 : 1;
  }
  return 0;
}
static inline void *coax_fs_memcpy(void *dst, const void *src, size_t n) {
  unsigned char *d = (unsigned char *)dst;
  const unsigned char *s = (const unsigned char *)src;
  for (size_t i = 0; i < n; i++) d[i] = s[i];
  return dst;
}
static inline void *coax_fs_memset(void *dst, int c, size_t n) {
  unsigned char *d = (unsigned char *)dst;
  for (size_t i = 0; i < n; i++) d[i] = (unsigned char)c;
  return dst;
}

#define COAX_INT_OPS(T, N, SIGNED, MIN)                                                                  \
  static inline T coax_add_##N(T a, T b, int32_t l) { T r; if (__builtin_add_overflow(a, b, &r)) coax_trap("integer overflow in '+'", l); return r; } \
  static inline T coax_sub_##N(T a, T b, int32_t l) { T r; if (__builtin_sub_overflow(a, b, &r)) coax_trap("integer overflow in '-'", l); return r; } \
  static inline T coax_mul_##N(T a, T b, int32_t l) { T r; if (__builtin_mul_overflow(a, b, &r)) coax_trap("integer overflow in '*'", l); return r; } \
  static inline T coax_neg_##N(T a, int32_t l) { T r; if (__builtin_sub_overflow((T)0, a, &r)) coax_trap("integer overflow in unary '-'", l); return r; } \
  static inline T coax_wadd_##N(T a, T b) { T r; __builtin_add_overflow(a, b, &r); return r; }         \
  static inline T coax_wsub_##N(T a, T b) { T r; __builtin_sub_overflow(a, b, &r); return r; }         \
  static inline T coax_wmul_##N(T a, T b) { T r; __builtin_mul_overflow(a, b, &r); return r; }         \
  static inline T coax_wneg_##N(T a) { T r; __builtin_sub_overflow((T)0, a, &r); return r; }           \
  static inline T coax_div_##N(T a, T b, int32_t l) {                                                   \
    if (b == 0) coax_trap("division by zero", l);                                                       \
    if (SIGNED && a == MIN && b == (T)-1) coax_trap("integer overflow in '/'", l);                      \
    return (T)(a / b);                                                                                  \
  }                                                                                                     \
  static inline T coax_mod_##N(T a, T b, int32_t l) {                                                   \
    if (b == 0) coax_trap("division by zero in '%'", l);                                                \
    if (SIGNED && b == (T)-1) return 0;                                                                 \
    return (T)(a % b);                                                                                  \
  }                                                                                                     \
  static inline T coax_shl_##N(T a, int64_t b, int32_t l) {                                             \
    if ((uint64_t)b >= (uint64_t)(8 * sizeof(T))) coax_trap("shift amount out of range", l);            \
    return (T)((uint64_t)a << b);                                                                       \
  }                                                                                                     \
  static inline T coax_shr_##N(T a, int64_t b, int32_t l) {                                             \
    if ((uint64_t)b >= (uint64_t)(8 * sizeof(T))) coax_trap("shift amount out of range", l);            \
    return (T)(a >> b);                                                                                 \
  }
COAX_INT_OPS(int8_t, s8, 1, INT8_MIN)
COAX_INT_OPS(int16_t, s16, 1, INT16_MIN)
COAX_INT_OPS(int32_t, s32, 1, INT32_MIN)
COAX_INT_OPS(int64_t, s64, 1, INT64_MIN)
COAX_INT_OPS(uint8_t, u8, 0, 0)
COAX_INT_OPS(uint16_t, u16, 0, 0)
COAX_INT_OPS(uint32_t, u32, 0, 0)
COAX_INT_OPS(uint64_t, u64, 0, 0)

static inline int64_t coax_index(int64_t i, int64_t n, int32_t l) {
  if (i < 0 || i >= n) coax_trap("index out of bounds", l);
  return i;
}
static inline void coax_slice_check(int64_t lo, int64_t hi, int64_t n, int32_t l) {
  if (lo < 0 || hi < lo || hi > n) coax_trap("slice out of bounds", l);
}
static inline uint8_t coax_byte(coax_string s, int64_t i, int32_t l) { return (uint8_t)s.data[coax_index(i, s.count, l)]; }
static inline coax_string coax_substr(coax_string s, int64_t lo, int64_t hi, int32_t l) {
  coax_slice_check(lo, hi, s.count, l);
  coax_string r = {s.data + lo, hi - lo};
  return r;
}
static inline _Bool coax_string_eq(coax_string a, coax_string b) {
  return a.count == b.count && (a.count == 0 || coax_fs_memcmp(a.data, b.data, (size_t)a.count) == 0);
}

static inline int64_t coax_cast_ss(int64_t v, int64_t lo, int64_t hi, int32_t l) {
  if (v < lo || v > hi) coax_trap("cast out of range", l);
  return v;
}
static inline uint64_t coax_cast_su(int64_t v, uint64_t hi, int32_t l) {
  if (v < 0 || (uint64_t)v > hi) coax_trap("cast out of range", l);
  return (uint64_t)v;
}
static inline int64_t coax_cast_us(uint64_t v, int64_t hi, int32_t l) {
  if (v > (uint64_t)hi) coax_trap("cast out of range", l);
  return (int64_t)v;
}
static inline uint64_t coax_cast_uu(uint64_t v, uint64_t hi, int32_t l) {
  if (v > hi) coax_trap("cast out of range", l);
  return v;
}
static inline _Bool coax_bytes_overlap(const void *a, int64_t n, const void *b, int64_t m) {
  if(n<=0 || m<=0) return 0;
  uintptr_t x=(uintptr_t)a,y=(uintptr_t)b;
  return x<=y ? y-x<(uint64_t)n : x-y<(uint64_t)m;
}
)COAXRT";

static const char *FREESTANDING_FLOAT_RUNTIME = R"COAXRT(
static inline int64_t coax_ftoi_s(double v, int64_t lo, int64_t hi, int32_t l) {
  if (!(v >= -9223372036854775808.0 && v < 9223372036854775808.0)) coax_trap("cast out of range", l);
  int64_t i = (int64_t)v;
  if (i < lo || i > hi) coax_trap("cast out of range", l);
  return i;
}
static inline float coax_f32_from_bits(uint32_t x){float f;coax_fs_memcpy(&f,&x,4);return f;}
static inline double coax_f64_from_bits(uint64_t x){double f;coax_fs_memcpy(&f,&x,8);return f;}
static inline uint32_t coax_f32_bits(float f){uint32_t x;coax_fs_memcpy(&x,&f,4);return x;}
static inline uint64_t coax_f64_bits(double f){uint64_t x;coax_fs_memcpy(&x,&f,8);return x;}
static inline double coax_fs_fabs(double x) { return coax_f64_from_bits(coax_f64_bits(x) & UINT64_C(0x7fffffffffffffff)); }
static inline float coax_fs_fabsf(float x) { return coax_f32_from_bits(coax_f32_bits(x) & UINT32_C(0x7fffffff)); }
static inline double coax_fs_floor(double x) {
  if (x == 0.0 || !(x == x) || coax_fs_fabs(x) >= 4503599627370496.0) return x;
  int64_t i = (int64_t)x;
  double d = (double)i;
  return d > x ? d - 1.0 : d;
}
static inline float coax_fs_floorf(float x) {
  if (x == 0.0f || !(x == x) || coax_fs_fabsf(x) >= 8388608.0f) return x;
  int32_t i = (int32_t)x;
  float f = (float)i;
  return f > x ? f - 1.0f : f;
}
static inline double coax_fs_sqrt(double x) {
  if (x != x) return x;
  if (x < 0.0) return __builtin_nan("");
  if (x == 0.0 || !(x - x == 0.0)) return x;
  double scale = 1.0;
  uint64_t b = coax_f64_bits(x);
  if ((b >> 52) == 0) { x *= 0x1p+54; scale = 0x1p-27; b = coax_f64_bits(x); }
  double y = coax_f64_from_bits((b >> 1) + UINT64_C(0x1ff8000000000000));
  for (int i = 0; i < 6; i++) y = 0.5 * (y + x / y);
  return y * scale;
}
static inline float coax_fs_sqrtf(float x) { return (float)coax_fs_sqrt((double)x); }
static inline float coax_to_f32(double v, int32_t l) {
  if (v == v && (v - v) == 0.0 && coax_fs_fabs(v) >= 3.4028235677973366e38) coax_trap("cast out of range", l);
  return (float)v;
}
static inline uint64_t coax_ftoi_u(double v, uint64_t hi, int32_t l) {
  if (!(v > -1.0 && v < 18446744073709551616.0)) coax_trap("cast out of range", l);
  uint64_t u = (uint64_t)v;
  if (u > hi) coax_trap("cast out of range", l);
  return u;
}
)COAXRT";

static std::string freestanding_runtime(bool no_float) {
  std::string s = FREESTANDING_RUNTIME_HEAD;
  if (!no_float) s += FREESTANDING_FLOAT_RUNTIME;
  return s;
}

static const char *BPF_RUNTIME = R"COAXRT(/* Restricted Coax eBPF C runtime: zero libc, fail-closed verifier-safe checks. */
#if defined(__GNUC__)
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#pragma GCC diagnostic ignored "-Wunused-label"
#endif
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifndef SEC
#define SEC(name) __attribute__((section(name), used))
#endif
#ifndef COAX_BPF_INLINE
#define COAX_BPF_INLINE static inline __attribute__((always_inline))
#endif

typedef struct { const char *data; int64_t count; } coax_string;
#define COAX_STR(lit, n) ((coax_string){(lit), (n)})
#define coax_trap(what, line) ((void)(*coax_bpf_fault = 1))

COAX_BPF_INLINE int coax_fs_memcmp(const void *a, const void *b, size_t n) {
  const unsigned char *x = (const unsigned char *)a;
  const unsigned char *y = (const unsigned char *)b;
  for (size_t i = 0; i < n; i++) {
    if (x[i] != y[i]) return x[i] < y[i] ? -1 : 1;
  }
  return 0;
}
COAX_BPF_INLINE void *coax_fs_memcpy(void *dst, const void *src, size_t n) {
  unsigned char *d = (unsigned char *)dst;
  const unsigned char *s = (const unsigned char *)src;
  for (size_t i = 0; i < n; i++) d[i] = s[i];
  return dst;
}
COAX_BPF_INLINE void *coax_fs_memset(void *dst, int c, size_t n) {
  unsigned char *d = (unsigned char *)dst;
  for (size_t i = 0; i < n; i++) d[i] = (unsigned char)c;
  return dst;
}

#define COAX_BPF_SMALL_S(T, N, LO, HI)                                                                    \
  COAX_BPF_INLINE T coax_add_##N##_(T a, T b, int *f) { int64_t r = (int64_t)a + (int64_t)b; if (r < LO || r > HI) { *f = 1; return 0; } return (T)r; } \
  COAX_BPF_INLINE T coax_sub_##N##_(T a, T b, int *f) { int64_t r = (int64_t)a - (int64_t)b; if (r < LO || r > HI) { *f = 1; return 0; } return (T)r; } \
  COAX_BPF_INLINE T coax_mul_##N##_(T a, T b, int *f) { int64_t r = (int64_t)a * (int64_t)b; if (r < LO || r > HI) { *f = 1; return 0; } return (T)r; } \
  COAX_BPF_INLINE T coax_neg_##N##_(T a, int *f) { int64_t r = -(int64_t)a; if (r < LO || r > HI) { *f = 1; return 0; } return (T)r; } \
  COAX_BPF_INLINE T coax_wadd_##N(T a, T b) { return (T)((uint64_t)a + (uint64_t)b); }                   \
  COAX_BPF_INLINE T coax_wsub_##N(T a, T b) { return (T)((uint64_t)a - (uint64_t)b); }                   \
  COAX_BPF_INLINE T coax_wmul_##N(T a, T b) { return (T)((uint64_t)a * (uint64_t)b); }                   \
  COAX_BPF_INLINE T coax_wneg_##N(T a) { return (T)((uint64_t)0 - (uint64_t)a); }                        \
  COAX_BPF_INLINE T coax_div_##N##_(T a, T b, int *f) {                                                  \
    if (b == 0 || (a == (T)LO && b == (T)-1)) { *f = 1; return 0; }                                      \
    uint64_t ua = a < 0 ? (uint64_t)0 - (uint64_t)(int64_t)a : (uint64_t)(int64_t)a;                     \
    uint64_t ub = b < 0 ? (uint64_t)0 - (uint64_t)(int64_t)b : (uint64_t)(int64_t)b;                     \
    uint64_t q = ua / ub;                                                                                \
    return ((a < 0) ^ (b < 0)) ? (T)((uint64_t)0 - q) : (T)q;                                            \
  }                                                                                                      \
  COAX_BPF_INLINE T coax_mod_##N##_(T a, T b, int *f) {                                                  \
    if (b == 0) { *f = 1; return 0; }                                                                    \
    if (b == (T)-1) return 0;                                                                            \
    uint64_t ua = a < 0 ? (uint64_t)0 - (uint64_t)(int64_t)a : (uint64_t)(int64_t)a;                     \
    uint64_t ub = b < 0 ? (uint64_t)0 - (uint64_t)(int64_t)b : (uint64_t)(int64_t)b;                     \
    uint64_t r = ua % ub;                                                                                \
    return a < 0 ? (T)((uint64_t)0 - r) : (T)r;                                                          \
  }                                                                                                      \
  COAX_BPF_INLINE T coax_shl_##N##_(T a, int64_t b, int *f) {                                            \
    if ((uint64_t)b >= (uint64_t)(8 * sizeof(T))) { *f = 1; return 0; }                                  \
    return (T)((uint64_t)a << b);                                                                        \
  }                                                                                                      \
  COAX_BPF_INLINE T coax_shr_##N##_(T a, int64_t b, int *f) {                                            \
    if ((uint64_t)b >= (uint64_t)(8 * sizeof(T))) { *f = 1; return 0; }                                  \
    return (T)(a >> b);                                                                                  \
  }

#define COAX_BPF_SMALL_U(T, N, HI)                                                                       \
  COAX_BPF_INLINE T coax_add_##N##_(T a, T b, int *f) { uint64_t r = (uint64_t)a + (uint64_t)b; if (r > HI) { *f = 1; return 0; } return (T)r; } \
  COAX_BPF_INLINE T coax_sub_##N##_(T a, T b, int *f) { if (b > a) { *f = 1; return 0; } return (T)(a - b); } \
  COAX_BPF_INLINE T coax_mul_##N##_(T a, T b, int *f) { uint64_t r = (uint64_t)a * (uint64_t)b; if (r > HI) { *f = 1; return 0; } return (T)r; } \
  COAX_BPF_INLINE T coax_neg_##N##_(T a, int *f) { if (a != 0) { *f = 1; return 0; } return 0; }         \
  COAX_BPF_INLINE T coax_wadd_##N(T a, T b) { return (T)((uint64_t)a + (uint64_t)b); }                   \
  COAX_BPF_INLINE T coax_wsub_##N(T a, T b) { return (T)((uint64_t)a - (uint64_t)b); }                   \
  COAX_BPF_INLINE T coax_wmul_##N(T a, T b) { return (T)((uint64_t)a * (uint64_t)b); }                   \
  COAX_BPF_INLINE T coax_wneg_##N(T a) { return (T)((uint64_t)0 - (uint64_t)a); }                        \
  COAX_BPF_INLINE T coax_div_##N##_(T a, T b, int *f) { if (b == 0) { *f = 1; return 0; } return (T)(a / b); } \
  COAX_BPF_INLINE T coax_mod_##N##_(T a, T b, int *f) { if (b == 0) { *f = 1; return 0; } return (T)(a % b); } \
  COAX_BPF_INLINE T coax_shl_##N##_(T a, int64_t b, int *f) {                                            \
    if ((uint64_t)b >= (uint64_t)(8 * sizeof(T))) { *f = 1; return 0; }                                  \
    return (T)((uint64_t)a << b);                                                                        \
  }                                                                                                      \
  COAX_BPF_INLINE T coax_shr_##N##_(T a, int64_t b, int *f) {                                            \
    if ((uint64_t)b >= (uint64_t)(8 * sizeof(T))) { *f = 1; return 0; }                                  \
    return (T)(a >> b);                                                                                  \
  }

COAX_BPF_SMALL_S(int8_t, s8, INT8_MIN, INT8_MAX)
COAX_BPF_SMALL_S(int16_t, s16, INT16_MIN, INT16_MAX)
COAX_BPF_SMALL_S(int32_t, s32, INT32_MIN, INT32_MAX)
COAX_BPF_SMALL_U(uint8_t, u8, UINT8_MAX)
COAX_BPF_SMALL_U(uint16_t, u16, UINT16_MAX)
COAX_BPF_SMALL_U(uint32_t, u32, UINT32_MAX)

COAX_BPF_INLINE int64_t coax_add_s64_(int64_t a, int64_t b, int *f) {
  int64_t r = (int64_t)((uint64_t)a + (uint64_t)b);
  if (((a ^ r) & (b ^ r)) < 0) { *f = 1; return 0; }
  return r;
}
COAX_BPF_INLINE int64_t coax_sub_s64_(int64_t a, int64_t b, int *f) {
  int64_t r = (int64_t)((uint64_t)a - (uint64_t)b);
  if (((a ^ b) & (a ^ r)) < 0) { *f = 1; return 0; }
  return r;
}
COAX_BPF_INLINE uint64_t coax_umul64_checked_(uint64_t a, uint64_t b, int *f) {
  uint64_t a_hi = a >> 32, a_lo = a & UINT64_C(0xffffffff);
  uint64_t b_hi = b >> 32, b_lo = b & UINT64_C(0xffffffff);
  if (a_hi != 0 && b_hi != 0) { *f = 1; return 0; }
  uint64_t cross = a_hi * b_lo + b_hi * a_lo;
  if (cross > UINT64_C(0xffffffff)) { *f = 1; return 0; }
  uint64_t p_lo = a_lo * b_lo;
  uint64_t p_hi = cross << 32;
  uint64_t r = p_lo + p_hi;
  if (r < p_lo) { *f = 1; return 0; }
  return r;
}
COAX_BPF_INLINE int64_t coax_mul_s64_(int64_t a, int64_t b, int *f) {
  uint64_t ua = a < 0 ? (uint64_t)0 - (uint64_t)a : (uint64_t)a;
  uint64_t ub = b < 0 ? (uint64_t)0 - (uint64_t)b : (uint64_t)b;
  int ov = 0;
  uint64_t ur = coax_umul64_checked_(ua, ub, &ov);
  if (ov) { *f = 1; return 0; }
  if ((a < 0) ^ (b < 0)) {
    if (ur > (uint64_t)INT64_MAX + 1u) { *f = 1; return 0; }
    return (int64_t)((uint64_t)0 - ur);
  }
  if (ur > (uint64_t)INT64_MAX) { *f = 1; return 0; }
  return (int64_t)ur;
}
COAX_BPF_INLINE int64_t coax_neg_s64_(int64_t a, int *f) {
  if (a == INT64_MIN) { *f = 1; return 0; }
  return (int64_t)((uint64_t)0 - (uint64_t)a);
}
COAX_BPF_INLINE int64_t coax_wadd_s64(int64_t a, int64_t b) { return (int64_t)((uint64_t)a + (uint64_t)b); }
COAX_BPF_INLINE int64_t coax_wsub_s64(int64_t a, int64_t b) { return (int64_t)((uint64_t)a - (uint64_t)b); }
COAX_BPF_INLINE int64_t coax_wmul_s64(int64_t a, int64_t b) { return (int64_t)((uint64_t)a * (uint64_t)b); }
COAX_BPF_INLINE int64_t coax_wneg_s64(int64_t a) { return (int64_t)((uint64_t)0 - (uint64_t)a); }
COAX_BPF_INLINE int64_t coax_div_s64_(int64_t a, int64_t b, int *f) {
  if (b == 0 || (a == INT64_MIN && b == -1)) { *f = 1; return 0; }
  uint64_t ua = a < 0 ? (uint64_t)0 - (uint64_t)a : (uint64_t)a;
  uint64_t ub = b < 0 ? (uint64_t)0 - (uint64_t)b : (uint64_t)b;
  uint64_t q = ua / ub;
  return ((a < 0) ^ (b < 0)) ? (int64_t)((uint64_t)0 - q) : (int64_t)q;
}
COAX_BPF_INLINE int64_t coax_mod_s64_(int64_t a, int64_t b, int *f) {
  if (b == 0) { *f = 1; return 0; }
  if (b == -1) return 0;
  uint64_t ua = a < 0 ? (uint64_t)0 - (uint64_t)a : (uint64_t)a;
  uint64_t ub = b < 0 ? (uint64_t)0 - (uint64_t)b : (uint64_t)b;
  uint64_t r = ua % ub;
  return a < 0 ? (int64_t)((uint64_t)0 - r) : (int64_t)r;
}
COAX_BPF_INLINE int64_t coax_shl_s64_(int64_t a, int64_t b, int *f) {
  if ((uint64_t)b >= 64u) { *f = 1; return 0; }
  return (int64_t)((uint64_t)a << b);
}
COAX_BPF_INLINE int64_t coax_shr_s64_(int64_t a, int64_t b, int *f) {
  if ((uint64_t)b >= 64u) { *f = 1; return 0; }
  return a >> b;
}

COAX_BPF_INLINE uint64_t coax_add_u64_(uint64_t a, uint64_t b, int *f) { uint64_t r = a + b; if (r < a) { *f = 1; return 0; } return r; }
COAX_BPF_INLINE uint64_t coax_sub_u64_(uint64_t a, uint64_t b, int *f) { if (b > a) { *f = 1; return 0; } return a - b; }
COAX_BPF_INLINE uint64_t coax_mul_u64_(uint64_t a, uint64_t b, int *f) { return coax_umul64_checked_(a, b, f); }
COAX_BPF_INLINE uint64_t coax_neg_u64_(uint64_t a, int *f) { if (a != 0) { *f = 1; return 0; } return 0; }
COAX_BPF_INLINE uint64_t coax_wadd_u64(uint64_t a, uint64_t b) { return a + b; }
COAX_BPF_INLINE uint64_t coax_wsub_u64(uint64_t a, uint64_t b) { return a - b; }
COAX_BPF_INLINE uint64_t coax_wmul_u64(uint64_t a, uint64_t b) { return a * b; }
COAX_BPF_INLINE uint64_t coax_wneg_u64(uint64_t a) { return (uint64_t)0 - a; }
COAX_BPF_INLINE uint64_t coax_div_u64_(uint64_t a, uint64_t b, int *f) { if (b == 0) { *f = 1; return 0; } return a / b; }
COAX_BPF_INLINE uint64_t coax_mod_u64_(uint64_t a, uint64_t b, int *f) { if (b == 0) { *f = 1; return 0; } return a % b; }
COAX_BPF_INLINE uint64_t coax_shl_u64_(uint64_t a, int64_t b, int *f) { if ((uint64_t)b >= 64u) { *f = 1; return 0; } return a << b; }
COAX_BPF_INLINE uint64_t coax_shr_u64_(uint64_t a, int64_t b, int *f) { if ((uint64_t)b >= 64u) { *f = 1; return 0; } return a >> b; }

#define coax_add_s8(a, b, l) coax_add_s8_(a, b, coax_bpf_fault)
#define coax_add_s16(a, b, l) coax_add_s16_(a, b, coax_bpf_fault)
#define coax_add_s32(a, b, l) coax_add_s32_(a, b, coax_bpf_fault)
#define coax_add_s64(a, b, l) coax_add_s64_(a, b, coax_bpf_fault)
#define coax_add_u8(a, b, l) coax_add_u8_(a, b, coax_bpf_fault)
#define coax_add_u16(a, b, l) coax_add_u16_(a, b, coax_bpf_fault)
#define coax_add_u32(a, b, l) coax_add_u32_(a, b, coax_bpf_fault)
#define coax_add_u64(a, b, l) coax_add_u64_(a, b, coax_bpf_fault)
#define coax_sub_s8(a, b, l) coax_sub_s8_(a, b, coax_bpf_fault)
#define coax_sub_s16(a, b, l) coax_sub_s16_(a, b, coax_bpf_fault)
#define coax_sub_s32(a, b, l) coax_sub_s32_(a, b, coax_bpf_fault)
#define coax_sub_s64(a, b, l) coax_sub_s64_(a, b, coax_bpf_fault)
#define coax_sub_u8(a, b, l) coax_sub_u8_(a, b, coax_bpf_fault)
#define coax_sub_u16(a, b, l) coax_sub_u16_(a, b, coax_bpf_fault)
#define coax_sub_u32(a, b, l) coax_sub_u32_(a, b, coax_bpf_fault)
#define coax_sub_u64(a, b, l) coax_sub_u64_(a, b, coax_bpf_fault)
#define coax_mul_s8(a, b, l) coax_mul_s8_(a, b, coax_bpf_fault)
#define coax_mul_s16(a, b, l) coax_mul_s16_(a, b, coax_bpf_fault)
#define coax_mul_s32(a, b, l) coax_mul_s32_(a, b, coax_bpf_fault)
#define coax_mul_s64(a, b, l) coax_mul_s64_(a, b, coax_bpf_fault)
#define coax_mul_u8(a, b, l) coax_mul_u8_(a, b, coax_bpf_fault)
#define coax_mul_u16(a, b, l) coax_mul_u16_(a, b, coax_bpf_fault)
#define coax_mul_u32(a, b, l) coax_mul_u32_(a, b, coax_bpf_fault)
#define coax_mul_u64(a, b, l) coax_mul_u64_(a, b, coax_bpf_fault)
#define coax_neg_s8(a, l) coax_neg_s8_(a, coax_bpf_fault)
#define coax_neg_s16(a, l) coax_neg_s16_(a, coax_bpf_fault)
#define coax_neg_s32(a, l) coax_neg_s32_(a, coax_bpf_fault)
#define coax_neg_s64(a, l) coax_neg_s64_(a, coax_bpf_fault)
#define coax_neg_u8(a, l) coax_neg_u8_(a, coax_bpf_fault)
#define coax_neg_u16(a, l) coax_neg_u16_(a, coax_bpf_fault)
#define coax_neg_u32(a, l) coax_neg_u32_(a, coax_bpf_fault)
#define coax_neg_u64(a, l) coax_neg_u64_(a, coax_bpf_fault)
#define coax_div_s8(a, b, l) coax_div_s8_(a, b, coax_bpf_fault)
#define coax_div_s16(a, b, l) coax_div_s16_(a, b, coax_bpf_fault)
#define coax_div_s32(a, b, l) coax_div_s32_(a, b, coax_bpf_fault)
#define coax_div_s64(a, b, l) coax_div_s64_(a, b, coax_bpf_fault)
#define coax_div_u8(a, b, l) coax_div_u8_(a, b, coax_bpf_fault)
#define coax_div_u16(a, b, l) coax_div_u16_(a, b, coax_bpf_fault)
#define coax_div_u32(a, b, l) coax_div_u32_(a, b, coax_bpf_fault)
#define coax_div_u64(a, b, l) coax_div_u64_(a, b, coax_bpf_fault)
#define coax_mod_s8(a, b, l) coax_mod_s8_(a, b, coax_bpf_fault)
#define coax_mod_s16(a, b, l) coax_mod_s16_(a, b, coax_bpf_fault)
#define coax_mod_s32(a, b, l) coax_mod_s32_(a, b, coax_bpf_fault)
#define coax_mod_s64(a, b, l) coax_mod_s64_(a, b, coax_bpf_fault)
#define coax_mod_u8(a, b, l) coax_mod_u8_(a, b, coax_bpf_fault)
#define coax_mod_u16(a, b, l) coax_mod_u16_(a, b, coax_bpf_fault)
#define coax_mod_u32(a, b, l) coax_mod_u32_(a, b, coax_bpf_fault)
#define coax_mod_u64(a, b, l) coax_mod_u64_(a, b, coax_bpf_fault)
#define coax_shl_s8(a, b, l) coax_shl_s8_(a, b, coax_bpf_fault)
#define coax_shl_s16(a, b, l) coax_shl_s16_(a, b, coax_bpf_fault)
#define coax_shl_s32(a, b, l) coax_shl_s32_(a, b, coax_bpf_fault)
#define coax_shl_s64(a, b, l) coax_shl_s64_(a, b, coax_bpf_fault)
#define coax_shl_u8(a, b, l) coax_shl_u8_(a, b, coax_bpf_fault)
#define coax_shl_u16(a, b, l) coax_shl_u16_(a, b, coax_bpf_fault)
#define coax_shl_u32(a, b, l) coax_shl_u32_(a, b, coax_bpf_fault)
#define coax_shl_u64(a, b, l) coax_shl_u64_(a, b, coax_bpf_fault)
#define coax_shr_s8(a, b, l) coax_shr_s8_(a, b, coax_bpf_fault)
#define coax_shr_s16(a, b, l) coax_shr_s16_(a, b, coax_bpf_fault)
#define coax_shr_s32(a, b, l) coax_shr_s32_(a, b, coax_bpf_fault)
#define coax_shr_s64(a, b, l) coax_shr_s64_(a, b, coax_bpf_fault)
#define coax_shr_u8(a, b, l) coax_shr_u8_(a, b, coax_bpf_fault)
#define coax_shr_u16(a, b, l) coax_shr_u16_(a, b, coax_bpf_fault)
#define coax_shr_u32(a, b, l) coax_shr_u32_(a, b, coax_bpf_fault)
#define coax_shr_u64(a, b, l) coax_shr_u64_(a, b, coax_bpf_fault)

COAX_BPF_INLINE int64_t coax_index_(int64_t i, int64_t n, int *f) {
  if (i < 0 || i >= n) { *f = 1; return 0; }
  return i;
}
COAX_BPF_INLINE void coax_slice_check_(int64_t lo, int64_t hi, int64_t n, int *f) {
  if (lo < 0 || hi < lo || hi > n) *f = 1;
}
COAX_BPF_INLINE int64_t coax_cast_ss_(int64_t v, int64_t lo, int64_t hi, int *f) {
  if (v < lo || v > hi) { *f = 1; return 0; }
  return v;
}
COAX_BPF_INLINE uint64_t coax_cast_su_(int64_t v, uint64_t hi, int *f) {
  if (v < 0 || (uint64_t)v > hi) { *f = 1; return 0; }
  return (uint64_t)v;
}
COAX_BPF_INLINE int64_t coax_cast_us_(uint64_t v, int64_t hi, int *f) {
  if (v > (uint64_t)hi) { *f = 1; return 0; }
  return (int64_t)v;
}
COAX_BPF_INLINE uint64_t coax_cast_uu_(uint64_t v, uint64_t hi, int *f) {
  if (v > hi) { *f = 1; return 0; }
  return v;
}
#define coax_index(i, n, l) coax_index_(i, n, coax_bpf_fault)
#define coax_slice_check(lo, hi, n, l) coax_slice_check_(lo, hi, n, coax_bpf_fault)
#define coax_cast_ss(v, lo, hi, l) coax_cast_ss_(v, lo, hi, coax_bpf_fault)
#define coax_cast_su(v, hi, l) coax_cast_su_(v, hi, coax_bpf_fault)
#define coax_cast_us(v, hi, l) coax_cast_us_(v, hi, coax_bpf_fault)
#define coax_cast_uu(v, hi, l) coax_cast_uu_(v, hi, coax_bpf_fault)

COAX_BPF_INLINE _Bool coax_bytes_overlap(const void *a, int64_t n, const void *b, int64_t m) {
  if (n <= 0 || m <= 0) return 0;
  uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
  return x <= y ? y - x < (uint64_t)n : x - y < (uint64_t)m;
}
)COAXRT";

static const char *RUNTIME = R"COAXRT(/* Coax float arithmetic is plain IEEE, one rounding per operation: no fused
   multiply-add, so results match compile-time evaluation and other compilers. */
#pragma STDC FP_CONTRACT OFF
/* Generated code carries the whole runtime and keeps every declared local. */
#if defined(__GNUC__)
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#endif
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

typedef struct { const char *data; int64_t count; } coax_string;
#define COAX_STR(lit, n) ((coax_string){(lit), (n)})
#if defined(__cplusplus)
#define COAX_NORETURN [[noreturn]]
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define COAX_NORETURN _Noreturn
#elif defined(__GNUC__)
#define COAX_NORETURN __attribute__((noreturn))
#else
#define COAX_NORETURN
#endif

COAX_NORETURN static void coax_trap(const char *what, int32_t line) {
  fflush(stdout);
  fprintf(stderr, "%s:%d: %s\n", coax_source_path, line, what);
  abort();
}

/* Checked arithmetic for every integer width. Debug builds call the
   checked forms, release builds the wrapping ones (spelled with the
   overflow builtins so no C undefined behavior remains). Division by zero,
   bad shifts, bounds and casts trap in every build. */
#define COAX_INT_OPS(T, N, SIGNED, MIN)                                                                  \
  static inline T coax_add_##N(T a, T b, int32_t l) { T r; if (__builtin_add_overflow(a, b, &r)) coax_trap("integer overflow in '+'", l); return r; } \
  static inline T coax_sub_##N(T a, T b, int32_t l) { T r; if (__builtin_sub_overflow(a, b, &r)) coax_trap("integer overflow in '-'", l); return r; } \
  static inline T coax_mul_##N(T a, T b, int32_t l) { T r; if (__builtin_mul_overflow(a, b, &r)) coax_trap("integer overflow in '*'", l); return r; } \
  static inline T coax_neg_##N(T a, int32_t l) { T r; if (__builtin_sub_overflow((T)0, a, &r)) coax_trap("integer overflow in unary '-'", l); return r; } \
  static inline T coax_wadd_##N(T a, T b) { T r; __builtin_add_overflow(a, b, &r); return r; }         \
  static inline T coax_wsub_##N(T a, T b) { T r; __builtin_sub_overflow(a, b, &r); return r; }         \
  static inline T coax_wmul_##N(T a, T b) { T r; __builtin_mul_overflow(a, b, &r); return r; }         \
  static inline T coax_wneg_##N(T a) { T r; __builtin_sub_overflow((T)0, a, &r); return r; }           \
  static inline T coax_div_##N(T a, T b, int32_t l) {                                                   \
    if (b == 0) coax_trap("division by zero", l);                                                       \
    if (SIGNED && a == MIN && b == (T)-1) coax_trap("integer overflow in '/'", l);                      \
    return (T)(a / b);                                                                                  \
  }                                                                                                     \
  static inline T coax_mod_##N(T a, T b, int32_t l) {                                                   \
    if (b == 0) coax_trap("division by zero in '%'", l);                                                \
    if (SIGNED && b == (T)-1) return 0;                                                                 \
    return (T)(a % b);                                                                                  \
  }                                                                                                     \
  static inline T coax_shl_##N(T a, int64_t b, int32_t l) {                                             \
    if ((uint64_t)b >= (uint64_t)(8 * sizeof(T))) coax_trap("shift amount out of range", l);            \
    return (T)((uint64_t)a << b);                                                                       \
  }                                                                                                     \
  static inline T coax_shr_##N(T a, int64_t b, int32_t l) {                                             \
    if ((uint64_t)b >= (uint64_t)(8 * sizeof(T))) coax_trap("shift amount out of range", l);            \
    return (T)(a >> b);                                                                                 \
  }
COAX_INT_OPS(int8_t, s8, 1, INT8_MIN)
COAX_INT_OPS(int16_t, s16, 1, INT16_MIN)
COAX_INT_OPS(int32_t, s32, 1, INT32_MIN)
COAX_INT_OPS(int64_t, s64, 1, INT64_MIN)
COAX_INT_OPS(uint8_t, u8, 0, 0)
COAX_INT_OPS(uint16_t, u16, 0, 0)
COAX_INT_OPS(uint32_t, u32, 0, 0)
COAX_INT_OPS(uint64_t, u64, 0, 0)

static inline int64_t coax_index(int64_t i, int64_t n, int32_t l) {
  if (i < 0 || i >= n) coax_trap("index out of bounds", l);
  return i;
}
static inline void coax_slice_check(int64_t lo, int64_t hi, int64_t n, int32_t l) {
  if (lo < 0 || hi < lo || hi > n) coax_trap("slice out of bounds", l);
}
static inline uint8_t coax_byte(coax_string s, int64_t i, int32_t l) { return (uint8_t)s.data[coax_index(i, s.count, l)]; }
static inline coax_string coax_substr(coax_string s, int64_t lo, int64_t hi, int32_t l) {
  coax_slice_check(lo, hi, s.count, l);
  coax_string r = {s.data + lo, hi - lo};
  return r;
}
static inline _Bool coax_string_eq(coax_string a, coax_string b) {
  return a.count == b.count && (a.count == 0 || memcmp(a.data, b.data, (size_t)a.count) == 0);
}

/* Checked casts: the value must fit the target, in every build. */
static inline int64_t coax_cast_ss(int64_t v, int64_t lo, int64_t hi, int32_t l) {
  if (v < lo || v > hi) coax_trap("cast out of range", l);
  return v;
}
static inline uint64_t coax_cast_su(int64_t v, uint64_t hi, int32_t l) {
  if (v < 0 || (uint64_t)v > hi) coax_trap("cast out of range", l);
  return (uint64_t)v;
}
static inline int64_t coax_cast_us(uint64_t v, int64_t hi, int32_t l) {
  if (v > (uint64_t)hi) coax_trap("cast out of range", l);
  return (int64_t)v;
}
static inline uint64_t coax_cast_uu(uint64_t v, uint64_t hi, int32_t l) {
  if (v > hi) coax_trap("cast out of range", l);
  return v;
}
static inline int64_t coax_ftoi_s(double v, int64_t lo, int64_t hi, int32_t l) {
  if (!(v >= -9223372036854775808.0 && v < 9223372036854775808.0)) coax_trap("cast out of range", l);
  int64_t i = (int64_t)v;
  if (i < lo || i > hi) coax_trap("cast out of range", l);
  return i;
}
static inline _Bool coax_bytes_overlap(const void *a, int64_t n, const void *b, int64_t m) {
  if(n<=0 || m<=0) return 0;
  uintptr_t x=(uintptr_t)a,y=(uintptr_t)b;
  return x<=y ? y-x<(uint64_t)n : x-y<(uint64_t)m;
}
static inline float coax_f32_from_bits(uint32_t x){float f;memcpy(&f,&x,4);return f;}
static inline double coax_f64_from_bits(uint64_t x){double f;memcpy(&f,&x,8);return f;}
static inline uint32_t coax_f32_bits(float f){uint32_t x;memcpy(&x,&f,4);return x;}
static inline uint64_t coax_f64_bits(double f){uint64_t x;memcpy(&x,&f,8);return x;}
static inline float coax_to_f32(double v, int32_t l) {
  /* Finite values that would round to infinity do not fit; inf and nan stay. */
  if (isfinite(v) && fabs(v) >= 3.4028235677973366e38) coax_trap("cast out of range", l);
  return (float)v;
}
static inline uint64_t coax_ftoi_u(double v, uint64_t hi, int32_t l) {
  if (!(v > -1.0 && v < 18446744073709551616.0)) coax_trap("cast out of range", l);
  uint64_t u = (uint64_t)v;
  if (u > hi) coax_trap("cast out of range", l);
  return u;
}

/* Output. Floats print the shortest text that reads back as the same
   value, with a ".0" when it would otherwise look like an integer. */
static void coax_put(coax_string s) { fwrite(s.data, 1, (size_t)s.count, stdout); }
static void coax_print_int(int64_t v) { printf("%lld", (long long)v); }
static void coax_print_uint(uint64_t v) { printf("%llu", (unsigned long long)v); }
static void coax_print_bool(_Bool v) { fputs(v ? "true" : "false", stdout); }
static void coax_print_float(double v, int is_f32) {
  char buf[64];
  if (v != v) { fputs("nan", stdout); return; }
  if (v > 1.7976931348623157e308) { fputs("inf", stdout); return; }
  if (v < -1.7976931348623157e308) { fputs("-inf", stdout); return; }
  int p = 1;
  for (; p < 17; p++) {
    snprintf(buf, sizeof buf, "%.*e", p - 1, v);
    if (is_f32 ? (float)strtod(buf, 0) == (float)v : strtod(buf, 0) == v) break;
  }
  const char *e = strchr(buf, 'e');
  int exponent = e ? atoi(e + 1) : 0;
  if (exponent >= -5 && exponent < 17) {
    int decimals = p - 1 - exponent;
    snprintf(buf, sizeof buf, "%.*f", decimals > 0 ? decimals : 0, v);
    fputs(buf, stdout);
    if (!strchr(buf, '.')) fputs(".0", stdout);
  } else {
    snprintf(buf, sizeof buf, "%.*g", p, v);
    fputs(buf, stdout);
  }
}
static void coax_show_string(coax_string s) {
  fputc('"', stdout);
  for (int64_t i = 0; i < s.count; i++) {
    char c = s.data[i];
    if (c == '"' || c == '\\') { fputc('\\', stdout); fputc(c, stdout); }
    else if (c == '\n') fputs("\\n", stdout);
    else if (c == '\t') fputs("\\t", stdout);
    else if (c == '\r') fputs("\\r", stdout);
    else if (c == 0) fputs("\\0", stdout);
    else fputc(c, stdout);
  }
  fputc('"', stdout);
}
)COAXRT";
// Emitted only into programs that use value_barrier, so the seeds stay as they are.
static const char *ZERO_RUNTIME = R"COAXRT(
/* Observable stores on native and wasm. Allocation/lifetime remain caller
   premises; an empty view never offsets or dereferences a null pointer. */
static void coax_secure_zero(void *data, int64_t count, size_t width, int32_t line) {
  if(count<0 || (uint64_t)count>SIZE_MAX/width || (count && !data))coax_trap("invalid secure_zero view",line);
  volatile unsigned char *p=(volatile unsigned char *)data;
  size_t bytes=(size_t)count*width;
  for(size_t i=0;i<bytes;i++)p[i]=0;
}
)COAXRT";
static const char *BARRIER_RUNTIME = R"COAXRT(/* value_barrier (spec section 9): the value comes back unchanged, and the
   optimizer can't see through it to branch on a secret. Native: an empty asm
   that claims to change the register. wasm32 has no such asm: a call to an
   identity that is never inlined, through a volatile. */
#if defined(__wasm__) || !defined(__GNUC__)
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static uint64_t coax_value_barrier_u64(uint64_t x){volatile uint64_t v=x;return v;}
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static uint32_t coax_value_barrier_u32(uint32_t x){volatile uint32_t v=x;return v;}
#else
static inline uint64_t coax_value_barrier_u64(uint64_t x){__asm__("" : "+r"(x));return x;}
static inline uint32_t coax_value_barrier_u32(uint32_t x){__asm__("" : "+r"(x));return x;}
#endif
)COAXRT";

// Emitted only into programs with an #inline procedure, so the seeds stay as they are.
static const char *INLINE_RUNTIME = R"COAXRT(/* #inline (spec section 7.1): the C compiler copies the body into each
   caller. wasm32 keeps the call: a 128-bit product is four 32-bit ones
   there, and a module would grow by the whole body at every call. */
#if defined(__GNUC__) && !defined(__wasm__)
#define COAX_INLINE static inline __attribute__((always_inline))
#else
#define COAX_INLINE static
#endif
)COAXRT";

/* Loop versioning (Emitter::versioned_for): a loop whose indexes are affine
   in for-counters with invariant bounds first computes each index's
   interval, and every subexpression's, in exact int64 endpoints. When every
   endpoint fits and every index is inside its view or array, a copy of the
   loop without those checks runs; otherwise the checked loop runs, so a trap
   happens exactly where it would have. */
static const char *IV_RUNTIME = R"COAXRT(
typedef struct { int64_t lo, hi; } coax_iv;
static inline __attribute__((unused)) int coax_iv_add(coax_iv a, coax_iv b, coax_iv *r) {
  return !__builtin_add_overflow(a.lo, b.lo, &r->lo) && !__builtin_add_overflow(a.hi, b.hi, &r->hi);
}
static inline __attribute__((unused)) int coax_iv_sub(coax_iv a, coax_iv b, coax_iv *r) {
  return !__builtin_sub_overflow(a.lo, b.hi, &r->lo) && !__builtin_sub_overflow(a.hi, b.lo, &r->hi);
}
static inline __attribute__((unused)) int coax_iv_mul(coax_iv a, coax_iv b, coax_iv *r) {
  int64_t p[4];
  if (__builtin_mul_overflow(a.lo, b.lo, &p[0]) || __builtin_mul_overflow(a.lo, b.hi, &p[1]) ||
      __builtin_mul_overflow(a.hi, b.lo, &p[2]) || __builtin_mul_overflow(a.hi, b.hi, &p[3])) return 0;
  r->lo = p[0]; r->hi = p[0];
  for (int i = 1; i < 4; i++) { if (p[i] < r->lo) r->lo = p[i]; if (p[i] > r->hi) r->hi = p[i]; }
  return 1;
}
)COAXRT";

// add_checked, sub_checked, mul_checked: 1 with the result in *r when it fits
// the type, else 0 with *r untouched; add_sat, sub_sat, mul_sat: the result,
// or the bound it passed. One definition for every build, so a debug build, a
// release build and #run agree (spec section 9).
static const char *INTOPS_RUNTIME = R"COAXRT(
#define COAX_INTOPS_CHECKED(T, N)                                                                          \
  static inline __attribute__((unused)) int coax_add_checked_##N(T a, T b, T *r) { T v; if (__builtin_add_overflow(a, b, &v)) return 0; *r = v; return 1; } \
  static inline __attribute__((unused)) int coax_sub_checked_##N(T a, T b, T *r) { T v; if (__builtin_sub_overflow(a, b, &v)) return 0; *r = v; return 1; } \
  static inline __attribute__((unused)) int coax_mul_checked_##N(T a, T b, T *r) { T v; if (__builtin_mul_overflow(a, b, &v)) return 0; *r = v; return 1; }
#define COAX_INTOPS_SIGNED(T, N, MIN, MAX)                                                                 \
  COAX_INTOPS_CHECKED(T, N)                                                                                \
  static inline __attribute__((unused)) T coax_add_sat_##N(T a, T b) { T v; if (!__builtin_add_overflow(a, b, &v)) return v; return b < 0 ? MIN : MAX; } \
  static inline __attribute__((unused)) T coax_sub_sat_##N(T a, T b) { T v; if (!__builtin_sub_overflow(a, b, &v)) return v; return b < 0 ? MAX : MIN; } \
  static inline __attribute__((unused)) T coax_mul_sat_##N(T a, T b) { T v; if (!__builtin_mul_overflow(a, b, &v)) return v; return (a < 0) != (b < 0) ? MIN : MAX; }
#define COAX_INTOPS_UNSIGNED(T, N, MAX)                                                                    \
  COAX_INTOPS_CHECKED(T, N)                                                                                \
  static inline __attribute__((unused)) T coax_add_sat_##N(T a, T b) { T v; if (!__builtin_add_overflow(a, b, &v)) return v; return MAX; } \
  static inline __attribute__((unused)) T coax_sub_sat_##N(T a, T b) { T v; if (!__builtin_sub_overflow(a, b, &v)) return v; return 0; } \
  static inline __attribute__((unused)) T coax_mul_sat_##N(T a, T b) { T v; if (!__builtin_mul_overflow(a, b, &v)) return v; return MAX; }
COAX_INTOPS_SIGNED(int8_t, s8, INT8_MIN, INT8_MAX)
COAX_INTOPS_SIGNED(int16_t, s16, INT16_MIN, INT16_MAX)
COAX_INTOPS_SIGNED(int32_t, s32, INT32_MIN, INT32_MAX)
COAX_INTOPS_SIGNED(int64_t, s64, INT64_MIN, INT64_MAX)
COAX_INTOPS_UNSIGNED(uint8_t, u8, UINT8_MAX)
COAX_INTOPS_UNSIGNED(uint16_t, u16, UINT16_MAX)
COAX_INTOPS_UNSIGNED(uint32_t, u32, UINT32_MAX)
COAX_INTOPS_UNSIGNED(uint64_t, u64, UINT64_MAX)
)COAXRT";

static const char *WRAP_RUNTIME = R"COAXRT(
static inline uint32_t coax_add_wrap_u32(uint32_t a,uint32_t b){return (uint32_t)(a+b);}
static inline uint32_t coax_sub_wrap_u32(uint32_t a,uint32_t b){return (uint32_t)(a-b);}
static inline uint32_t coax_mul_wrap_u32(uint32_t a,uint32_t b){return (uint32_t)(a*b);}
static inline uint32_t coax_rotl_u32(uint32_t a,uint32_t b){unsigned k=(unsigned)(b&31u);return (uint32_t)((a<<k)|(a>>((32u-k)&31u)));}
static inline uint32_t coax_rotr_u32(uint32_t a,uint32_t b){unsigned k=(unsigned)(b&31u);return (uint32_t)((a>>k)|(a<<((32u-k)&31u)));}
static inline uint64_t coax_add_wrap_u64(uint64_t a,uint64_t b){return (uint64_t)(a+b);}
static inline uint64_t coax_sub_wrap_u64(uint64_t a,uint64_t b){return (uint64_t)(a-b);}
static inline uint64_t coax_mul_wrap_u64(uint64_t a,uint64_t b){return (uint64_t)(a*b);}
static inline uint64_t coax_rotl_u64(uint64_t a,uint64_t b){unsigned k=(unsigned)(b&63u);return (uint64_t)((a<<k)|(a>>((64u-k)&63u)));}
static inline uint64_t coax_rotr_u64(uint64_t a,uint64_t b){unsigned k=(unsigned)(b&63u);return (uint64_t)((a>>k)|(a<<((64u-k)&63u)));}
)COAXRT";

// Uses the named Coax record declared in Types; inserted only when used.
static const char *WIDE_RUNTIME = R"COAXRT(
static inline coax_t_CoaxU64Product coax_mul_wide(uint64_t a,uint64_t b) {
#if defined(__SIZEOF_INT128__) && !defined(__wasm__)
  unsigned __int128 p=(unsigned __int128)a*b;
  return (coax_t_CoaxU64Product){(uint64_t)(p>>64),(uint64_t)p};
#else
  uint64_t a0=(uint32_t)a,a1=a>>32,b0=(uint32_t)b,b1=b>>32;
  uint64_t p00=a0*b0,p01=a0*b1,p10=a1*b0,p11=a1*b1;
  uint64_t carry=(p00>>32)+(uint32_t)p01+(uint32_t)p10;
  return (coax_t_CoaxU64Product){p11+(p01>>32)+(p10>>32)+(carry>>32),
                              (p00&UINT64_C(0xffffffff))|(carry<<32)};
#endif
}
)COAXRT";

static const char *REF_OF_VERIFY_RUNTIME = R"COAXRT(
static inline uint64_t coax_rv_ulp_f32(float a, float b) {
  if (isnan(a) && isnan(b)) return 0;
  if (isnan(a) || isnan(b)) return UINT64_MAX;
  if (a == b) return 0;
  if (isinf(a) || isinf(b)) return UINT64_MAX;
  uint32_t ua = 0, ub = 0;
  memcpy(&ua, &a, 4);
  memcpy(&ub, &b, 4);
  uint32_t oa = (ua & 0x80000000u) ? (~ua + 1u) : (ua | 0x80000000u);
  uint32_t ob = (ub & 0x80000000u) ? (~ub + 1u) : (ub | 0x80000000u);
  return (uint64_t)(oa > ob ? oa - ob : ob - oa);
}
static inline uint64_t coax_rv_ulp_f64(double a, double b) {
  if (isnan(a) && isnan(b)) return 0;
  if (isnan(a) || isnan(b)) return UINT64_MAX;
  if (a == b) return 0;
  if (isinf(a) || isinf(b)) return UINT64_MAX;
  uint64_t ua = 0, ub = 0;
  memcpy(&ua, &a, 8);
  memcpy(&ub, &b, 8);
  uint64_t oa = (ua & UINT64_C(0x8000000000000000)) ? (~ua + UINT64_C(1)) : (ua | UINT64_C(0x8000000000000000));
  uint64_t ob = (ub & UINT64_C(0x8000000000000000)) ? (~ub + UINT64_C(1)) : (ub | UINT64_C(0x8000000000000000));
  return oa > ob ? oa - ob : ob - oa;
}
static inline _Bool coax_rv_fp_ok(double a, double b, uint64_t ulp_err, _Bool has_ulp, uint64_t ulp,
                                  _Bool has_abs, double abs_tol, _Bool has_rel, double rel_tol) {
  if (ulp_err == 0) return 1;
  if (isnan(a) || isnan(b) || isinf(a) || isinf(b)) return 0;
  double abs_err = fabs(a - b);
  if (has_ulp && ulp_err <= ulp) return 1;
  if (has_abs && abs_err <= abs_tol) return 1;
  if (has_rel && abs_err <= rel_tol * fabs(b)) return 1;
  return 0;
}
static inline void coax_rv_fail_fp(const char *proc, const char *ref, const char *where, int64_t idx,
                            double a, double b, uint64_t ulp_err, const char *tol, int32_t line) {
  char loc[128], msg[512];
  if (idx >= 0) snprintf(loc, sizeof loc, "%s[%lld]", where, (long long)idx);
  else snprintf(loc, sizeof loc, "%s", where);
  double abs_err = (isnan(a) || isnan(b)) ? (double)NAN : fabs(a - b);
  if (ulp_err == UINT64_MAX)
    snprintf(msg, sizeof msg, "#ref_of mismatch in '%s' against '%s' at %s: actual = %.9g, expected_ref = %.9g, abs_err = %.9g, ulp_err = inf (%s)",
             proc, ref, loc, a, b, abs_err, tol);
  else
    snprintf(msg, sizeof msg, "#ref_of mismatch in '%s' against '%s' at %s: actual = %.9g, expected_ref = %.9g, abs_err = %.9g, ulp_err = %llu (%s)",
             proc, ref, loc, a, b, abs_err, (unsigned long long)ulp_err, tol);
  coax_trap(msg, line);
}
static inline void coax_rv_fail_i64(const char *proc, const char *ref, const char *where, int64_t idx,
                             int64_t a, int64_t b, int32_t line) {
  char loc[128], msg[512];
  if (idx >= 0) snprintf(loc, sizeof loc, "%s[%lld]", where, (long long)idx);
  else snprintf(loc, sizeof loc, "%s", where);
  snprintf(msg, sizeof msg, "#ref_of mismatch in '%s' against '%s' at %s: actual = %lld, expected_ref = %lld",
           proc, ref, loc, (long long)a, (long long)b);
  coax_trap(msg, line);
}
static inline void coax_rv_fail_u64(const char *proc, const char *ref, const char *where, int64_t idx,
                             uint64_t a, uint64_t b, int32_t line) {
  char loc[128], msg[512];
  if (idx >= 0) snprintf(loc, sizeof loc, "%s[%lld]", where, (long long)idx);
  else snprintf(loc, sizeof loc, "%s", where);
  snprintf(msg, sizeof msg, "#ref_of mismatch in '%s' against '%s' at %s: actual = %llu, expected_ref = %llu",
           proc, ref, loc, (unsigned long long)a, (unsigned long long)b);
  coax_trap(msg, line);
}
static inline void coax_rv_fail_bool(const char *proc, const char *ref, const char *where, int64_t idx,
                              _Bool a, _Bool b, int32_t line) {
  char loc[128], msg[512];
  if (idx >= 0) snprintf(loc, sizeof loc, "%s[%lld]", where, (long long)idx);
  else snprintf(loc, sizeof loc, "%s", where);
  snprintf(msg, sizeof msg, "#ref_of mismatch in '%s' against '%s' at %s: actual = %s, expected_ref = %s",
           proc, ref, loc, a ? "true" : "false", b ? "true" : "false");
  coax_trap(msg, line);
}
)COAXRT";

// Warp kernels (compute.cpp fills this before emission): lane loops,
// per-lane arrays and their element offsets, and the MMA primitive's calls.
struct WarpInfo {
  std::set<const Stmt *> lane_loops, lane_arrays;
  std::map<const Expr *, int64_t> lane_index;  // index expression lane*k+c -> k
  std::set<const ProcDecl *> warp_kernels;
  std::set<const Expr *> mma_calls;
  // Group kernels: thread loops and per-thread arrays by group size T,
  // per-thread indexes thread*k+c -> k, each kernel's threadgroup arrays,
  // matrix accumulators and the Apple matrix primitives' calls by kind.
  std::map<const Stmt *, int64_t> thread_loops, thread_arrays;
  std::map<const Expr *, int64_t> thread_index;
  std::map<const ProcDecl *, int64_t> group_kernels;
  std::map<const ProcDecl *, std::vector<const Stmt *>> shared_arrays;
  std::set<const Stmt *> shared_decls, accumulators;
  std::map<const Expr *, int> apple_calls;
};
WarpInfo g_warp;
#ifndef COAX_BOOTSTRAP_IMPORTER
static bool is_vec4_load_primitive(const ProcDecl *p) { return p && EGN_is_vec4_load_name({p->name.data, p->name.count}); }
#else
static bool is_vec4_load_primitive(const ProcDecl *) { return false; }
#endif

namespace {

// A unique, kind-prefixed spelling of a type for generated names.
std::string tag(Type t) {
  if (t->physical) return tag(t->physical);
  switch (t->kind) {
    case TypeKind::integer: return t == T_INT ? "s64" : t->name;
    case TypeKind::floating: return t->name;
    case TypeKind::bool_: return "bool";
    case TypeKind::string_: return "string";
    case TypeKind::struct_: case TypeKind::enum_:
      // A generic struct instance is its template's name and its bindings' key: t_Pair__3int.
      if (t->kind == TypeKind::struct_ && t->struct_decl->key.count) {
        std::string k = to_std(t->struct_decl->name) + "__" + to_std(t->struct_decl->key);
        return t->scope ? "q" + std::to_string(t->scope) + "t_" + k : "t_" + k;
      }
      // A name two modules declare is spelled by its module scope; coax_q never comes from a user name.
      if (t->scope) return "q" + std::to_string(t->scope) + "t_" + to_std(t->kind == TypeKind::struct_ ? t->struct_decl->name : t->enum_decl->name);
      return "t_" + t->name;
    case TypeKind::union_: return (t->scope ? "q"+std::to_string(t->scope) : "")+"u_"+to_std(t->union_decl->name);
    case TypeKind::result: {std::string a=tag(t->elem),b=tag(t->sum_error);return "r_"+std::to_string(a.size())+"_"+a+"_"+std::to_string(b.size())+"_"+b;}
    case TypeKind::optional: {std::string a=tag(t->elem);return "o_"+std::to_string(a.size())+"_"+a;}
    case TypeKind::array: return "a" + std::to_string(t->length) + "_" + tag(t->elem);
    case TypeKind::view: return std::string(t->length==1 ? "rv_" : "v_") + tag(t->elem);
    default: return "void";
  }
}

std::string c_type(Type t) {
  if (t->physical) return c_type(t->physical);
  switch (t->kind) {
    case TypeKind::void_: return "void";
    case TypeKind::integer: return std::string(t->is_signed ? "int" : "uint") + std::to_string(t->bits) + "_t";
    case TypeKind::floating: return t == &T_F32 ? "float" : "double";
    case TypeKind::bool_: return "_Bool";
    case TypeKind::string_: return "coax_string";
    default: return "coax_" + tag(t);
  }
}

int32_t sum_count(Type t) {return t->kind==TypeKind::union_ ? t->union_decl->variants.count : 2;}
Type sum_payload(Type t,int32_t alternative) {
  if(t->kind==TypeKind::union_)return t->union_decl->variants[alternative].type;
  if(t->kind==TypeKind::result)return alternative==0 ? t->elem : t->sum_error;
  return alternative==0 ? &T_VOID : t->elem;
}
std::string sum_member(int32_t alternative){return "v"+std::to_string(alternative);}
std::string sum_construct(Type t,int32_t alternative,const std::string &payload) {
  std::string text="(("+c_type(t)+"){.tag = "+std::to_string(alternative);
  if(sum_payload(t,alternative)!=&T_VOID)text+=", .payload."+sum_member(alternative)+" = "+payload;
  return text+"})";
}

std::string int_tag(Type t) {
  Type base = t->kind == TypeKind::enum_ ? t->elem : t;
  return std::string(base->is_signed ? "s" : "u") + std::to_string(base->bits);
}

bool needs_init(Type t) {
  if (t->physical) return false;
  if (t->kind == TypeKind::array) return needs_init(t->elem);
  if (t->kind != TypeKind::struct_) return false;
  for (const Field &f : t->struct_decl->fields)
    if (f.init || needs_init(f.type)) return true;
  return false;
}

std::string c_string_text(Str s) {
  std::string out = "\"";
  for (int32_t i = 0; i < s.count; i++) {
    unsigned char c = (unsigned char)s.data[i];
    if (c == '"' || c == '\\') { out += '\\'; out += (char)c; }
    else if (c == '\n') out += "\\n";
    else if (c == '\t') out += "\\t";
    else if (c == '\r') out += "\\r";
    else if (c < 0x20 || c >= 0x7f || c == '?') {
      char buf[8];
      snprintf(buf, sizeof buf, "\\%03o", c);  // octal: never swallows a following digit
      out += buf;
    } else out += (char)c;
  }
  return out + "\"";
}

std::string int_text(Type t, uint64_t bits) {
  Type base = t->kind == TypeKind::enum_ ? t->elem : t;
  if (base->is_signed) {
    int64_t v = (int64_t)bits;
    std::string lit = v == INT64_MIN ? "INT64_MIN" : "INT64_C(" + std::to_string(v) + ")";
    return base == T_INT && t == base ? lit : "((" + c_type(t) + ")" + lit + ")";
  }
  std::string lit = "UINT64_C(" + std::to_string(bits) + ")";
  return base == &T_U64 && t == base ? lit : "((" + c_type(t) + ")" + lit + ")";
}

std::string float_text(Type t, double v) {
  if (std::isnan(v)) return t == &T_F32 ? "((float)__builtin_nan(\"\"))" : "__builtin_nan(\"\")";
  if (std::isinf(v)) return std::string(v < 0 ? "(-" : "(") + (t == &T_F32 ? "__builtin_inff())" : "__builtin_inf())");
  char buf[64];
  snprintf(buf, sizeof buf, "%a", v);  // exact: no decimal rounding between Coax and C
  return std::string(buf) + (t == &T_F32 ? "f" : "");
}

// Expressions that cannot trap, call or observe order.
bool trivial(const Expr *e) {
  switch (e->kind) {
    case ExprKind::int_lit: case ExprKind::float_lit: case ExprKind::bool_lit: case ExprKind::string_lit:
    case ExprKind::enum_value: case ExprKind::ct_value: case ExprKind::ident:
      return true;
    case ExprKind::field: return trivial(e->lhs);
    default: return false;
  }
}

// Ordered lowering decisions (r1a-ordered-lowering), shared by the C emitter
// and `coax lower`: both read the checked graph's effects (CK_effects), so the
// inspected order is the executed one. `traps` is false where trap order is
// not observable (GPU and shader emission).
struct LoweringPolicy { bool wrapping = false, traps = true; };
bool lowering_may_trap(const Expr *e, LoweringPolicy p) {
  return p.traps && !trivial(e) && (e->effects & (2 | (p.wrapping ? 0 : 4)));
}
// Operands are evaluated through temporaries in source order when one calls
// and another is not trivial, or when two may trap.
bool lowering_sequenced(const std::vector<const Expr *> &ops, LoweringPolicy p) {
  int calls = 0, nontrivial = 0, traps = 0;
  for(const Expr *e:ops)if(e && (e->effects & 8))return true;
  for (const Expr *e : ops) {
    if (has_call(e)) calls++;
    if (!trivial(e)) nontrivial++;
    if (lowering_may_trap(e, p)) traps++;
  }
  return (calls > 0 && nontrivial >= 2) || traps >= 2;
}
// `place = value`: the place's address is taken before the value runs.
bool lowering_place_first(const Expr *target, const Expr *value, LoweringPolicy p) {
  if((target->effects|value->effects)&8)return true;
  return (has_call(target) && !trivial(value)) || (has_call(value) && !trivial(target)) ||
         (lowering_may_trap(target, p) && lowering_may_trap(value, p));
}
// True when some operation inside e evaluates its operands through
// temporaries: e's C text assigns them, so it must not be spelled twice.
bool lowering_inner_sequenced(const Expr *e, LoweringPolicy p) {
  if (!e) return false;
  std::vector<const Expr *> ops;
  for (const Expr *x : {e->lhs, e->rhs, e->third}) if (x) ops.push_back(x);
  for (const Expr *a : e->args) ops.push_back(a);
  for (const FieldInit &f : e->fields) if (f.value) ops.push_back(f.value);
  if (ops.size() >= 2 && lowering_sequenced(ops, p)) return true;
  for (const Expr *x : ops) if (lowering_inner_sequenced(x, p)) return true;
  return false;
}
// `place op= value`: false when the place may be spelled twice in C. A place
// whose indexes are sequenced (`c[a[i-1]*256+a[i]] += 1`) is staged too, or
// `place = place op value` would assign its temporaries twice in one
// expression, which C leaves undefined.
bool lowering_compound_staged(const Expr *target, const Expr *value, LoweringPolicy p) {
  if((target->effects|value->effects)&8)return true;
  return has_call(target) || has_call(value) || (lowering_may_trap(target, p) && lowering_may_trap(value, p)) ||
         lowering_inner_sequenced(target, p);
}

// An lvalue in the generated C.
bool is_place(const Expr *e) {
  switch (e->kind) {
    case ExprKind::ident: return !e->constant;
    case ExprKind::old_: return true;
    case ExprKind::field: return e->field_index >= 0 && is_place(e->lhs);
    case ExprKind::index: return e->lhs->type->kind == TypeKind::view || (e->lhs->type->kind == TypeKind::array && is_place(e->lhs));
    default: return false;
  }
}

struct Operand {
  const Expr *e;
  bool lvalue;
  bool read_only = false;
};

std::string escape_path(const std::string &path);

std::string debug_path(const Source *src, Loc loc) {
  return std::filesystem::absolute(source_point(src,loc).path).lexically_normal().string();
}

std::string debug_line(const File *file, Loc loc) {
  auto point=source_point(file->src,loc);
  return "#line "+std::to_string(point.loc.line)+" \""+escape_path(debug_path(file->src,loc))+"\"\n";
}

static std::string transaction_capture_name(Type t){return "coax_tx_capture_"+tag(t);}

struct Emitter {
  const File *file;
  EmitOptions opts;
  bool verification = false;
  // A native check binary (native-check-run.cpp): output and host effects
  // stop the check (coax_nc_refuse) so the evaluator runs it instead, a
  // foreign procedure is such a stub, and each procedure marks itself run.
  bool check_binary = false;
  std::map<const ProcDecl *, size_t> coverage_ids;
  // Native mutants (#13582, coax/docs/native-mutants.md): the check binary
  // with every mutation site behind `coax_nm_mutant == ID`, 0 the unmutated
  // program. A site is the node the evaluator's mutant changes; its two
  // forms are that node emitted before and after the mutant's own change.
  NativeMutantPlan *mutants = nullptr;
  std::map<const Expr *, size_t> mutant_exprs;               // site index by expression
  std::map<const Stmt *, std::vector<size_t>> mutant_stmts;  // site indexes by statement
  const Stmt *mutant_inner = nullptr;                        // the statement whose own sites are being written
  bool versioned = false;               // a loop was versioned: the output needs IV_RUNTIME
  bool erasure = false;                // observable numeric-view stores are used
  int version_depth = 0;                // inside either copy of a versioned loop: no nested versioning
  std::set<const Expr *> unchecked;     // the fast copy's indexes, proven in range by its guard
  bool force_elide_bin = false;         // compound assignment whose arithmetic trap is statically proved
  bool suppress_by_ref = false;         // inside coax_dc_* helper where parameters are passed by value
  std::map<const ProcDecl *, std::string> verification_names;
  std::map<const Expr *, int32_t> verification_ct_ids;
  std::string out;          // the current function body
  int32_t indent = 0;
  int32_t temp_count = 0;
  std::vector<std::string> temps;           // declarations at the top of the current function
  std::vector<const Expr *> ct_values;      // compile-time aggregates, emitted as static constants
  // --split: the unit being emitted names its own compile-time values, so a
  // value added in one unit doesn't renumber another's (#12938).
  bool split = false;
  std::map<const Expr *, int32_t> *unit_ct_ids = nullptr;
  std::vector<const Expr *> *unit_ct_values = nullptr;
  bool wrapping = false;
  bool intops = false;                        // add_checked..mul_sat are used: emit their helpers
  bool wide = false;
  bool barrier = false;                       // value_barrier is used: emit its helpers
  bool inlined = false;                       // an #inline procedure is emitted: define COAX_INLINE
  bool strict_math = false;
  bool transactions = false;
  bool parallel_for_used = false;
  int32_t pf_helper_seq = 0;
  std::string pf_helper_fns;
  bool ref_of_verify = false;
  std::map<size_t,std::string> transaction_scopes;
  std::map<size_t,const Expr *> lease_releases;
  bool bpf_fail_used = false;
  struct TxLocal { Str name; Type type; bool writable; bool initialized; };
  std::vector<TxLocal> transaction_locals;
  std::vector<std::vector<const Stmt *>> defers;  // per open block
  std::vector<size_t> loop_scopes;          // defers.size() when each open loop began
  std::vector<const Stmt *> loop_post_inv_stmts; // post-body loop invariants for continue;
  const ProcDecl *current = nullptr;
  bool ret_temp = false;
  std::string ensures_result_expr;
  Loc debug_location{};
  bool mapping_active=false;

  void line_start() {
    if(opts.debug_info && mapping_active)out+=debug_line(file,debug_location);
    out.append((size_t)indent * 2,' ');
  }
  void line(const std::string &s) {
    line_start();
    out += s;
    out += '\n';
  }

  std::string new_temp(const std::string &type) {
    std::string name = "coax_t" + std::to_string(temp_count++);
    temps.push_back(type + " " + name + ";");
    return name;
  }

  std::string local_name(Str s) { return "l_" + to_std(s); }

  // Pass-by-const-pointer for internal procedures' immutable large aggregate
  // parameters (> 16 B) that cannot be aliased by any view reachable from the
  // procedure's parameters, have no local shadowing, and are not sliced.
  std::unordered_map<const ProcDecl *, uint64_t> ref_param_masks;
  uint64_t current_ref_mask = 0;

  static bool type_contains_value(Type hay, Type needle, std::unordered_set<Type> &seen) {
    if (!hay || !needle) return false;
    if (hay == needle) return true;
    if (!seen.insert(hay).second) return false;
    switch (hay->kind) {
      case TypeKind::array:
        return type_contains_value(hay->elem, needle, seen);
      case TypeKind::struct_:
        if (hay->struct_decl)
          for (const Field &f : hay->struct_decl->fields)
            if (type_contains_value(f.type, needle, seen)) return true;
        return false;
      case TypeKind::union_:
        if (hay->union_decl)
          for (const UnionVariant &v : hay->union_decl->variants)
            if (type_contains_value(v.type, needle, seen)) return true;
        return false;
      case TypeKind::optional:
        return type_contains_value(hay->elem, needle, seen);
      case TypeKind::result:
        return type_contains_value(hay->elem, needle, seen) || type_contains_value(hay->sum_error, needle, seen);
      default:
        return false;
    }
  }

  static void collect_view_elems(Type t, std::vector<Type> &out, std::unordered_set<Type> &seen) {
    if (!t || !seen.insert(t).second) return;
    switch (t->kind) {
      case TypeKind::view:
        if (t->elem) { out.push_back(t->elem); collect_view_elems(t->elem, out, seen); }
        break;
      case TypeKind::array:
      case TypeKind::optional:
        collect_view_elems(t->elem, out, seen);
        break;
      case TypeKind::result:
        collect_view_elems(t->elem, out, seen);
        collect_view_elems(t->sum_error, out, seen);
        break;
      case TypeKind::struct_:
        if (t->struct_decl)
          for (const Field &f : t->struct_decl->fields) collect_view_elems(f.type, out, seen);
        break;
      case TypeKind::union_:
        if (t->union_decl)
          for (const UnionVariant &v : t->union_decl->variants) collect_view_elems(v.type, out, seen);
        break;
      default:
        break;
    }
  }

  static bool type_has_view(Type t) {
    std::vector<Type> elems;
    std::unordered_set<Type> seen;
    collect_view_elems(t, elems, seen);
    return !elems.empty();
  }

  uint64_t by_ref_mask(const ProcDecl *p) {
    if (!p || opts.cuda || opts.metal || opts.metal_compute || opts.debug_info) return 0;
    if (opts.bpf) return 0;
    if (!p->body || p->export_c || p->foreign || p->inline_c || p->params.count == 0 || str_eq(p->name, "main")) return 0;
    auto it = ref_param_masks.find(p);
    if (it != ref_param_masks.end()) return it->second;
    bool any_large = false;
    for (int32_t i = 0; i < p->params.count && i < 64; i++) {
      Type t = p->params[i].type;
      if (t && (t->kind == TypeKind::struct_ || t->kind == TypeKind::array) && t->size > 16 && !type_has_view(t)) { any_large = true; break; }
    }
    if (!any_large) { ref_param_masks.emplace(p, 0); return 0; }
    std::vector<Type> view_elems;
    std::unordered_set<Type> seen_t;
    for (int32_t i = 0; i < p->params.count; i++) collect_view_elems(p->params[i].type, view_elems, seen_t);
    bool has_tx = false;
    std::unordered_set<std::string> shadowed, sliced;
    std::function<void(const Expr *)> walk_e;
    std::function<void(const Stmt *)> walk_s;
    walk_e = [&](const Expr *e) {
      if (!e || has_tx) return;
      if (e->kind == ExprKind::slice) {
        const Expr *r = e->lhs;
        while (r && (r->kind == ExprKind::field || r->kind == ExprKind::index)) r = r->lhs;
        if (r && r->kind == ExprKind::ident && !r->constant) sliced.insert(to_std(r->text));
      }
      walk_e(e->lhs); walk_e(e->rhs); walk_e(e->third);
      for (const Expr *a : e->args) walk_e(a);
      for (const FieldInit &f : e->fields) walk_e(f.value);
    };
    walk_s = [&](const Stmt *s) {
      if (!s || has_tx) return;
      if (s->kind == StmtKind::transaction_) { has_tx = true; return; }
      if (s->kind == StmtKind::var || s->kind == StmtKind::for_range || s->kind == StmtKind::for_each || s->kind == StmtKind::lease_ || s->kind == StmtKind::parallel_for) {
        if (s->name.count) shadowed.insert(to_std(s->name));
        if (s->name2.count) shadowed.insert(to_std(s->name2));
        if (s->kind == StmtKind::parallel_for) {
          for (const Stmt *vs : s->body) if (vs && vs->name.count) shadowed.insert(to_std(vs->name));
        }
      }
      walk_e(s->expr); walk_e(s->expr2); walk_e(s->target);
      for (const Expr *dec : s->decreases) walk_e(dec);
      for (const Stmt *ch : s->body) walk_s(ch);
      walk_s(s->then_); walk_s(s->else_);
      for (const SwitchCase *arm : s->cases) {
        if (arm->binding && arm->binding->name.count) shadowed.insert(to_std(arm->binding->name));
        walk_e(arm->enum_pattern);
        walk_s(arm->body);
      }
    };
    for (const ContractClause &c : p->contracts) walk_e(c.expr);
    for (const Expr *dec : p->decreases) walk_e(dec);
    walk_s(p->body);
    uint64_t mask = 0;
    if (!has_tx) {
      for (int32_t i = 0; i < p->params.count && i < 64; i++) {
        Type t = p->params[i].type;
        if (!t || (t->kind != TypeKind::struct_ && t->kind != TypeKind::array) || t->size <= 16 || type_has_view(t)) continue;
        const std::string nm = to_std(p->params[i].name);
        if (shadowed.count(nm) || sliced.count(nm)) continue;
        bool aliased = false;
        for (Type ve : view_elems) {
          std::unordered_set<Type> vs;
          if (type_contains_value(ve, t, vs)) { aliased = true; break; }
        }
        if (!aliased) mask |= (uint64_t)1 << i;
      }
    }
    ref_param_masks.emplace(p, mask);
    return mask;
  }

  bool is_current_ref_param(Str name) const {
    if (!current_ref_mask || !current) return false;
    for (int32_t i = 0; i < current->params.count && i < 64; i++)
      if (((current_ref_mask >> i) & 1u) && str_eq(current->params[i].name, name)) return true;
    return false;
  }
  bool is_current_param(Str name) const {
    if (!current) return false;
    for (int32_t i = 0; i < current->params.count; i++)
      if (str_eq(current->params[i].name, name)) return true;
    return false;
  }

  // "(x == y)" rather than "((x == y))", which compilers warn about.
  std::string condition(const Expr *e) {
    std::string c = ex(e);
    if (c.size() >= 2 && c.front() == '(' && c.back() == ')') {
      int depth = 0;
      size_t i = 0;
      for (; i < c.size(); i++) {
        depth += c[i] == '(' ? 1 : c[i] == ')' ? -1 : 0;
        if (depth == 0) break;
      }
      if (i == c.size() - 1) return c;
    }
    return "(" + c + ")";
  }

  // The pointer type of a temporary holding the address of a place.
  std::string pointer_type(const Expr *place, bool read = false) {
    const Expr *root=place;
    bool crossed_view=false;
    while(root && (root->kind==ExprKind::index || root->kind==ExprKind::field)) {
      if(root->kind==ExprKind::index && root->lhs->type->kind==TypeKind::view) {
        crossed_view=true;
        if(root->lhs->type->length==1) read=true;
      }
      root=root->lhs;
    }
    if(!crossed_view && root && root->kind==ExprKind::ident && !root->constant && is_current_ref_param(root->text)) read=true;
    return std::string(read ? "const " : "") + c_type(place->type) + " *";
  }
  // C's math.h names, with the float variants for f32; Metal overloads.
  std::string math_name(const Expr *e) {
    std::string name = e->intrinsic == Intrinsic::abs ? "fabs" : to_std(e->text);
    if (opts.metal) return e->intrinsic == Intrinsic::abs ? "abs" : name;
    if (opts.freestanding) {
      const bool f32 = e->type == &T_F32;
      if (e->intrinsic == Intrinsic::abs) return f32 ? "coax_fs_fabsf" : "coax_fs_fabs";
      if (e->intrinsic == Intrinsic::floor) return f32 ? "coax_fs_floorf" : "coax_fs_floor";
      if (e->intrinsic == Intrinsic::sqrt) return f32 ? "coax_fs_sqrtf" : "coax_fs_sqrt";
      if (e->intrinsic == Intrinsic::sin || e->intrinsic == Intrinsic::cos ||
          e->intrinsic == Intrinsic::exp || e->intrinsic == Intrinsic::log ||
          e->intrinsic == Intrinsic::tan || e->intrinsic == Intrinsic::pow) {
        strict_math = true;
        return "coax_sm_" + name + (f32 ? "f" : "");
      }
    }
    if ((e->intrinsic==Intrinsic::sin || e->intrinsic==Intrinsic::cos ||
                      e->intrinsic==Intrinsic::exp || e->intrinsic==Intrinsic::log)) {
      strict_math=true;
      return "coax_sm_"+name+(e->type==&T_F32?"f":"");
    }
    return name + (e->type == &T_F32 ? "f" : "");
  }
  std::string proc_name(const ProcDecl *p) {
    if (verification) {
      auto found = verification_names.find(p);
      if (found != verification_names.end()) return found->second;
    }
    if (p->export_c || p->foreign || p->bpf_sec.count != 0) return to_std(p->name);
    std::string base = p->scope ? "coax_q" + std::to_string(p->scope) + "p_" + to_std(p->name) : "coax_p_" + to_std(p->name);
    return p->origin ? base + "__" + to_std(p->key) : base;
  }
  std::string ref_proc_name(const ProcDecl *p) {
    if (verification) {
      auto found = verification_names.find(p);
      if (found != verification_names.end()) return found->second + "_r";
    }
    std::string base = p->scope ? "coax_q" + std::to_string(p->scope) + "pr_" + to_std(p->name) : "coax_pr_" + to_std(p->name);
    return p->origin ? base + "__" + to_std(p->key) : base;
  }

  // Evaluate operands left to right when order is observable; build() gets
  // the C text for each operand. A place (an lvalue in Coax) stays one in C:
  // a comma expression is not, so its address is taken inside it,
  // `(*(t = ..., &(place)))`, and it can be assigned to or addressed again.
  // The checked graph's effects (CK_effects) decide it: an operand that calls,
  // or two that may trap, are evaluated in Coax order through temporaries,
  // never left to C's unspecified operand order.
  LoweringPolicy policy() const { return {opts.wrapping, !opts.metal}; }
  template <class F> std::string ordered(const std::vector<Operand> &ops, F build, bool place = false) {
    std::vector<const Expr *> exprs;
    for (const Operand &o : ops) exprs.push_back(o.e);
    std::vector<std::string> texts;
    if (!lowering_sequenced(exprs, policy())) {
      for (const Operand &o : ops) texts.push_back(ex(o.e));
      return build(texts);
    }
    std::string prefix;
    for (const Operand &o : ops) {
      if (trivial(o.e)) {
        texts.push_back(ex(o.e));
        continue;
      }
      if (o.lvalue) {
        std::string t = new_temp(pointer_type(o.e,o.read_only));
        prefix += t + " = &(" + ex(o.e) + "), ";
        texts.push_back("(*" + t + ")");
      } else {
        std::string t = new_temp(c_type(o.e->type));
        prefix += t + " = " + ex(o.e) + ", ";
        texts.push_back(t);
      }
    }
    if (place) return "(*(" + prefix + "&(" + build(texts) + ")))";
    return "(" + prefix + build(texts) + ")";
  }

  std::string zero_value(Type t) {
    if (t->physical) return zero_value(t->physical);
    if (needs_init(t)) return "coax_init_" + tag(t) + "()";
    switch (t->kind) {
      case TypeKind::string_: return "COAX_STR(0, 0)";
      case TypeKind::optional: return sum_construct(t,t->sum_default,"");
      case TypeKind::struct_: case TypeKind::array: case TypeKind::view: return "((" + c_type(t) + "){0})";
      case TypeKind::floating: return t == &T_F32 ? "0.0f" : "0.0";
      default: return "((" + c_type(t) + ")0)";
    }
  }

  std::string ct_name(const Expr *e) {
    if (verification) {
      auto found = verification_ct_ids.find(e);
      if (found == verification_ct_ids.end()) {
        int32_t id = (int32_t)ct_values.size();
        verification_ct_ids.emplace(e, id);
        ct_values.push_back(e);
        return "coax_k" + std::to_string(id);
      }
      return "coax_k" + std::to_string(found->second);
    }
    if (unit_ct_ids) {
      auto found = unit_ct_ids->find(e);
      if (found != unit_ct_ids->end()) return "coax_k" + std::to_string(found->second);
      int32_t id = (int32_t)unit_ct_values->size();
      unit_ct_ids->emplace(e, id);
      unit_ct_values->push_back(e);
      return "coax_k" + std::to_string(id);
    }
    Expr *m = (Expr *)e;
    if (m->ct_id < 0) {
      m->ct_id = (int32_t)ct_values.size();
      ct_values.push_back(e);
    }
    return "coax_k" + std::to_string(m->ct_id);
  }

  // A compile-time value as a static initializer.
  std::string init_list(const Value &v) {
    Type t = v.type;
    if(t->physical) return init_list((*v.agg)[0]);
    switch (t->kind) {
      case TypeKind::integer: case TypeKind::enum_: return int_text(t, v.bits);
      case TypeKind::bool_: return v.bits ? "1" : "0";
      case TypeKind::floating: return float_text(t, v.f);
      case TypeKind::string_: return "{" + c_string_text(v.s) + ", " + std::to_string(v.s.count) + "}";
      case TypeKind::union_: case TypeKind::result: case TypeKind::optional: {
        std::string text="{.tag = "+std::to_string(v.sum_tag);
        if(sum_payload(t,(int32_t)v.sum_tag)!=&T_VOID)text+=", .payload."+sum_member((int32_t)v.sum_tag)+" = "+init_list((*v.agg)[0]);
        return text+"}";
      }
      case TypeKind::struct_: {
        std::string s = "{";
        const StructDecl *d = t->struct_decl;
        for (int32_t i = 0; i < d->fields.count; i++) {
          if (i) s += ", ";
          s += "." + to_std(d->fields[i].name) + " = " + init_list((*v.agg)[(size_t)i]);
        }
        if (!d->fields.count) s += "0";
        return s + "}";
      }
      case TypeKind::array: {
        std::string s = "{{";
        for (size_t i = 0; i < v.agg->size(); i++) {
          if (i) s += ", ";
          s += init_list((*v.agg)[i]);
        }
        return s + "}}";
      }
      default: return "{0}";
    }
  }

  // ---- expressions ----

  bool can_elide_expr(const Expr *e) const {
    return !mutants && !opts.bpf && file && file->trap_elide && file->trap_elide->codegen_elides_expr(e);
  }
  bool can_elide_assign(const Stmt *s) const {
    return !mutants && !opts.bpf && file && file->trap_elide && file->trap_elide->codegen_elides_assign(s);
  }
  bool can_elide_assert(const Stmt *s) const {
    return !mutants && !opts.bpf && file && file->trap_elide && file->trap_elide->codegen_elides_assert(s);
  }
  bool can_elide_while_decreases(const Stmt *s) const {
    return !mutants && file && file->trap_elide && file->trap_elide->codegen_elides_while_decreases(s);
  }
  bool can_elide_loop_invariants(const Stmt *s) const {
    return !mutants && file && file->trap_elide && file->trap_elide->codegen_elides_loop_invariants(s);
  }
  void emit_loop_invariants(const Stmt *s) {
    if (!s || s->invariants.count == 0 || can_elide_loop_invariants(s)) return;
    for (int32_t ci = 0; ci < s->invariants.count; ++ci) {
      const ContractClause &inv = s->invariants[ci];
      if (!inv.expr) continue;
      std::string iv = ex(inv.expr);
      const int32_t iline = inv.loc.line ? inv.loc.line : s->loc.line;
      if (opts.bpf) {
        line("if (!(" + iv + ")) { *coax_bpf_fault = 1; goto coax_bpf_fail; }");
        bpf_fail_used = true;
      } else {
        line("if (!(" + iv + ")) coax_trap(\"loop invariant violated\", " + std::to_string(iline) + ");");
      }
    }
  }
  static bool expr_mentions_ident(const Expr *root, Str nm) {
    bool hit = false;
    std::function<void(const Expr *)> walk = [&](const Expr *x) {
      if (!x || hit) return;
      if (x->kind == ExprKind::ident && !x->constant && str_eq(x->text, nm)) { hit = true; return; }
      walk(x->lhs); walk(x->rhs); walk(x->third);
      for (const Expr *a : x->args) walk(a);
      for (const FieldInit &fi : x->fields) walk(fi.value);
    };
    walk(root);
    return hit;
  }
  bool can_elide_call_decreases(const Expr *e) const {
    return !mutants && file && file->trap_elide && file->trap_elide->codegen_elides_call_decreases(e);
  }
  static std::string unsigned_int_c_type(Type t) {
    if (t && t->physical) t = t->physical;
    if (t && t->kind == TypeKind::enum_) t = t->elem;
    const int bits = t ? t->bits : 64;
    if (bits <= 8) return "uint8_t";
    if (bits <= 16) return "uint16_t";
    if (bits <= 32) return "uint32_t";
    return "uint64_t";
  }

  std::string arith(const char *name, const Expr *e) {
    if (force_elide_bin || can_elide_expr(e)) {
      std::string ct = c_type(e->type);
      std::string ut = unsigned_int_c_type(e->type);
      if (strcmp(name, "add") == 0 || strcmp(name, "sub") == 0 || strcmp(name, "mul") == 0) {
        const char *op = strcmp(name, "add") == 0 ? " + " : strcmp(name, "sub") == 0 ? " - " : " * ";
        return ordered({{e->lhs, false}, {e->rhs, false}}, [&](const std::vector<std::string> &t) {
          return "((" + ct + ")((" + ut + ")(" + t[0] + ")" + op + "(" + ut + ")(" + t[1] + ")))";
        });
      }
      if (strcmp(name, "div") == 0 || strcmp(name, "mod") == 0) {
        const char *op = strcmp(name, "div") == 0 ? " / " : " % ";
        return ordered({{e->lhs, false}, {e->rhs, false}}, [&](const std::vector<std::string> &t) {
          return "((" + ct + ")((" + ct + ")(" + t[0] + ")" + op + "(" + ct + ")(" + t[1] + ")))";
        });
      }
    }
    std::string fn = std::string("coax_") + (opts.wrapping && (strcmp(name, "add") == 0 || strcmp(name, "sub") == 0 || strcmp(name, "mul") == 0) ? "w" : "") +
                     name + "_" + int_tag(e->type);
    bool wrapping = fn.compare(0, 6, "coax_w") == 0;
    std::string line = std::to_string(e->loc.line);
    return ordered({{e->lhs, false}, {e->rhs, false}}, [&](const std::vector<std::string> &t) {
      return fn + "(" + t[0] + ", " + t[1] + (wrapping ? "" : ", " + line) + ")";
    });
  }

  std::string cast(const Expr *e) {
    Type to = e->type, from = e->lhs->type;
    std::string x = ex(e->lhs), line = std::to_string(e->loc.line);
    if (from == to) return x;
    if (to == &T_STRING) return std::string("coax_string_of_bytes") + (from->length==1 ? "_readonly" : "") + "(" + x + ")";
    if (to->kind == TypeKind::view && from->kind == TypeKind::view) {
      std::string v=new_temp(c_type(from));
      return "(" + v + " = " + x + ", ((" + c_type(to) + "){" + v + ".data, " + v + ".count}))";
    }
    if (to == &T_F32 && from == &T_F64 && !opts.metal) return "coax_to_f32(" + x + ", " + line + ")";
    if (is_float(to)) return "((" + c_type(to) + ")(" + x + "))";
    if (to->kind == TypeKind::enum_) {
      Type b = from->kind == TypeKind::enum_ ? from->elem : from;
      return b->is_signed ? "coax_to_" + tag(to) + "((int64_t)(" + x + "), 0, 1, " + line + ")"
                          : "coax_to_" + tag(to) + "(0, (uint64_t)(" + x + "), 0, " + line + ")";
    }
    Type tb = to->kind == TypeKind::enum_ ? to->elem : to;
    std::string ct = c_type(to);
    std::string lo = tb->is_signed ? (tb->bits == 64 ? "INT64_MIN" : "INT64_C(" + std::to_string(-(int64_t)1 << (tb->bits - 1)) + ")") : "0";
    std::string hi_s = "INT64_C(" + std::to_string(tb->bits == 64 ? INT64_MAX : ((int64_t)1 << (tb->bits - 1)) - 1) + ")";
    std::string hi_u = "UINT64_C(" + std::to_string(tb->bits == 64 ? UINT64_MAX : ((uint64_t)1 << tb->bits) - 1) + ")";
    if (is_float(from)) {
      return "((" + ct + ")" + (tb->is_signed ? "coax_ftoi_s((double)(" + x + "), " + lo + ", " + hi_s + ", " + line + ")"
                                              : "coax_ftoi_u((double)(" + x + "), " + hi_u + ", " + line + ")") + ")";
    }
    if (e->trunc) return "((" + ct + ")(" + x + "))";
    Type fb = from->kind == TypeKind::enum_ ? from->elem : from;
    if ((fb->is_signed == tb->is_signed && fb->bits <= tb->bits) ||
        (!fb->is_signed && tb->is_signed && fb->bits < tb->bits) || can_elide_expr(e))
      return "((" + ct + ")(" + x + "))";
    std::string fn;
    if (fb->is_signed) fn = tb->is_signed ? "coax_cast_ss((int64_t)(" + x + "), " + lo + ", " + hi_s
                                          : "coax_cast_su((int64_t)(" + x + "), " + hi_u;
    else fn = tb->is_signed ? "coax_cast_us((uint64_t)(" + x + "), " + hi_s : "coax_cast_uu((uint64_t)(" + x + "), " + hi_u;
    return "((" + ct + ")" + fn + ", " + line + "))";
  }

  std::map<const Expr *,std::string> lowered;
  bool control(const Expr *e) const {
    if(!e)return false;
    // A mutation site with operands: they are evaluated once, into temporaries, before either form.
    if(!mutant_exprs.empty() && (e->kind==ExprKind::binary || e->kind==ExprKind::call) && mutant_exprs.count(e))return true;
    if((e->effects&8) || e->kind==ExprKind::try_ || e->kind==ExprKind::or_else ||
       (e->kind==ExprKind::unary && e->op==Tok::bang && e->trunc))return true;
    for(const Expr *child:{e->lhs,e->rhs,e->third})if(control(child))return true;
    for(const Expr *child:e->args)if(control(child))return true;
    for(const FieldInit &field:e->fields)if(control(field.value))return true;
    return false;
  }
  std::string capture(const Expr *e,bool address=false) {
    std::string value=ex(e);
    if(e->type==&T_VOID){line(value+";");return "((void)0)";}
    std::string temp=new_temp(address ? pointer_type(e) : c_type(e->type));
    line(temp+" = "+(address ? "&("+value+")" : value)+";");
    return address ? "(*"+temp+")" : temp;
  }
  std::string lower_control(const Expr *e) {
    if(e->kind==ExprKind::unary && e->op==Tok::bang && e->trunc){
      std::string value=capture(e->lhs);
      if(!can_elide_expr(e)){
        if (opts.bpf) {
          line("if ("+value+".tag != 1) { *coax_bpf_fault = 1; goto coax_bpf_fail; }");
          bpf_fail_used = true;
        } else {
          line("if ("+value+".tag != 1) coax_trap(\"null optional unwrap\", "+std::to_string(e->loc.line)+");");
        }
      }
      return e->type==&T_VOID ? "((void)0)" : "("+value+").payload."+sum_member(1);
    }
    if(e->kind==ExprKind::try_ || e->kind==ExprKind::or_else){
      std::string value=capture(e->lhs);
      line("if ("+value+".tag >= "+std::to_string(sum_count(e->lhs->type))+") coax_trap(\"invalid sum tag\", "+std::to_string(e->loc.line)+");");
      if (opts.bpf) bpf_check_fault();
      int32_t success=e->lhs->type->kind==TypeKind::optional ? 1 : 0;
      std::string payload="("+value+").payload."+sum_member(success);
      if(e->kind==ExprKind::try_){
        line("if ("+value+".tag != "+std::to_string(success)+") {");indent++;
        std::string error=sum_payload(e->lhs->type,1-success)==&T_VOID ? "" : "("+value+").payload."+sum_member(1-success);
        std::string returned=new_temp(c_type(e->propagate_type));
        line(returned+" = "+sum_construct(e->propagate_type,e->sum_variant,error)+";");
        emit_defers_from(0,transaction_failure(e->propagate_type,returned));
        if(current)emit_ensures_contracts(current,returned);
        line("return "+returned+";");indent--;line("}");
        return e->type==&T_VOID ? "((void)0)" : payload;
      }
      std::string result=e->type==&T_VOID ? "" : new_temp(c_type(e->type));
      line("if ("+value+".tag == "+std::to_string(success)+") {");indent++;
      if(!result.empty())line(result+" = "+payload+";");
      indent--;line("} else {");indent++;
      std::string fallback=ex(e->rhs);line((result.empty()?"":result+" = ")+fallback+";");
      indent--;line("}");return result.empty()?"((void)0)":result;
    }
    if(e->kind==ExprKind::ifx || (e->kind==ExprKind::binary && (e->op==Tok::andand || e->op==Tok::oror))){
      std::string condition=capture(e->lhs),result=new_temp(c_type(e->type));
      line("if ("+condition+") {");indent++;
      if(e->kind==ExprKind::ifx){std::string yes=ex(e->rhs);line(result+" = "+yes+";");}
      else if(e->op==Tok::andand){std::string rhs=ex(e->rhs);line(result+" = "+rhs+";");}
      else line(result+" = 1;");
      indent--;line("} else {");indent++;
      if(e->kind==ExprKind::ifx){std::string no=ex(e->third);line(result+" = "+no+";");}
      else if(e->op==Tok::oror){std::string rhs=ex(e->rhs);line(result+" = "+rhs+";");}
      else line(result+" = 0;");
      indent--;line("}");return result;
    }
    std::vector<const Expr *> children;
    auto stage=[&](const Expr *child,bool address=false){if(child){lowered[child]=capture(child,address);children.push_back(child);}};
    if(e->kind==ExprKind::slice)stage(e->lhs,e->lhs->type->kind==TypeKind::array && is_place(e->lhs));
    else if(e->kind==ExprKind::index)stage(e->lhs,e->lhs->type->kind==TypeKind::array && is_place(e->lhs));
    else if(e->kind==ExprKind::field)stage(e->lhs,is_place(e->lhs));
    else stage(e->lhs);
    stage(e->rhs);stage(e->third);
    for(const Expr *arg:e->args)stage(arg);
    for(const FieldInit &field:e->fields)stage(field.value);
    std::string text=raw_ex(e);
    for(const Expr *child:children)lowered.erase(child);
    return text;
  }
  std::string ex(const Expr *e) {
    auto found=lowered.find(e);if(found!=lowered.end())return found->second;
    if(!mutant_exprs.empty()){auto site=mutant_exprs.find(e);if(site!=mutant_exprs.end())return mutant_ex(e,site->second);}
    return control(e) ? lower_control(e) : raw_ex(e);
  }

  // ---- native mutants ----
  std::string mutant_is(size_t index) {
    mutants->emitted[index] = 1;
    return "(coax_nm_mutant == " + std::to_string(mutants->sites[index].id) + ")";
  }
  // An expression site. A literal is a choice of two constants. `&&` and `||`
  // keep their short circuit: the left operand once, then the right one only
  // when the operator chosen needs it. Any other operator or lowered call
  // takes its operands once, in source order, then one of its two forms.
  std::string mutant_ex(const Expr *e, size_t index) {
    const NativeMutantSite &site = mutants->sites[index];
    const std::string is = mutant_is(index);
    if (e->kind == ExprKind::binary && (e->op == Tok::andand || e->op == Tok::oror)) {
      const bool conjunction = e->op == Tok::andand;
      std::string left = capture(e->lhs), result = new_temp(c_type(e->type));
      line("if (" + is + " ? " + (conjunction ? "!" : "") + left + " : " + (conjunction ? "" : "!") + left + ") {");
      indent++;
      std::string right = ex(e->rhs);
      line(result + " = " + right + ";");
      indent--; line("} else {"); indent++;
      line(result + " = " + left + ";");
      indent--; line("}");
      return result;
    }
    std::vector<const Expr *> children;
    if (e->kind == ExprKind::binary || e->kind == ExprKind::call) {
      auto stage = [&](const Expr *child) { if (child) { lowered[child] = capture(child); children.push_back(child); } };
      stage(e->lhs); stage(e->rhs);
      for (const Expr *argument : e->args) stage(argument);
    }
    std::string original = raw_ex(e);
    site.apply();
    std::string changed = raw_ex(e);
    site.undo();
    for (const Expr *child : children) lowered.erase(child);
    return "(" + is + " ? " + changed + " : " + original + ")";
  }
  // A condition whose statement has a negation site.
  std::string mutant_condition(const Stmt *s, const std::string &text) {
    auto found = mutant_stmts.find(s);
    if (found == mutant_stmts.end()) return text;
    for (size_t index : found->second)
      if (mutants->sites[index].kind == 2) return "(" + mutant_is(index) + " != (" + text + "))";  // a condition is 0 or 1
    return text;
  }
  // A statement's own sites: removed under one mutant, its compound operator
  // exchanged under another. The statement is written once for each form.
  void mutant_stmt(const Stmt *s, const std::vector<size_t> &sites) {
    const Stmt *outer = mutant_inner;
    mutant_inner = s;
    size_t removal = SIZE_MAX, exchange = SIZE_MAX;
    for (size_t index : sites) {
      if (mutants->sites[index].kind == 3) removal = index;
      if (mutants->sites[index].kind == 4) exchange = index;
    }
    if (removal != SIZE_MAX) { line("if (!" + mutant_is(removal) + ") {"); indent++; }
    if (exchange != SIZE_MAX) {
      const NativeMutantSite &site = mutants->sites[exchange];
      line("if " + mutant_is(exchange) + " {"); indent++;
      site.apply(); stmt(s); site.undo();
      indent--; line("} else {"); indent++;
      stmt(s);
      indent--; line("}");
    } else stmt(s);
    if (removal != SIZE_MAX) { indent--; line("}"); }
    mutant_inner = outer;
  }

  std::string raw_ex(const Expr *e) {
    std::string line = std::to_string(e->loc.line);
    switch (e->kind) {
      case ExprKind::int_lit: return int_text(e->type, e->int_value);
      case ExprKind::enum_value: return int_text(e->type, e->int_value);
      case ExprKind::float_lit:
        if (opts.metal) {
          // Metal gets decimal text: 9 digits round-trip any f32.
          char buf[64];
          snprintf(buf, sizeof buf, "%.9g", e->float_value);
          std::string t = buf;
          if (t.find_first_of(".eEn") == std::string::npos) t += ".0";
          return t + "f";
        }
        return float_text(e->type, e->float_value);
      case ExprKind::bool_lit: return e->int_value ? "1" : "0";
      case ExprKind::string_lit: return "COAX_STR(" + c_string_text(e->text) + ", " + std::to_string(e->text.count) + ")";
      case ExprKind::ct_value: return ct_name(e);
      case ExprKind::old_: return "coax_old_" + std::to_string(e->old_index);
      case ExprKind::hole:
        fputs("coax: internal error: unfinished ?_ hole reached the C emitter\n", stderr);
        abort();
      case ExprKind::ident:
        if (e->constant) return ex(e->constant->expr);
        if (!ensures_result_expr.empty() && str_eq(e->text, "result")) return ensures_result_expr;
        return is_current_ref_param(e->text) ? "(*" + local_name(e->text) + ")" : local_name(e->text);
      case ExprKind::run:
        // Evaluation must replace every #run with a target-independent literal.
        fputs("coax: internal error: unevaluated #run reached the C emitter\n", stderr);
        abort();
      case ExprKind::call: {
        if (e->byte_intrinsic != ByteIntrinsic::none) {
          if (e->byte_intrinsic == ByteIntrinsic::secure_zero) {
            erasure=true;
            std::string v=new_temp(c_type(e->args[0]->type));
            return "("+v+" = "+ex(e->args[0])+", coax_secure_zero("+v+".data, "+v+".count, sizeof(*"+v+".data), "+std::to_string(e->loc.line)+"))";
          }
          if (e->byte_intrinsic == ByteIntrinsic::bytes_overlap && check_binary) return "(coax_nc_refuse(\"storage overlap\"), (_Bool)0)";
          if (e->byte_intrinsic == ByteIntrinsic::bytes_overlap) {
            std::string a=new_temp(c_type(e->args[0]->type)),b=new_temp(c_type(e->args[1]->type));
            std::string x=ex(e->args[0]); std::string y=ex(e->args[1]);  // in source order (operands of + are unsequenced)
            return "("+a+" = "+x+", "+b+" = "+y+", coax_bytes_overlap("+a+".data, "+a+".count, "+b+".data, "+b+".count))";
          }
          if (e->byte_intrinsic == ByteIntrinsic::mul_wide) {
            wide=true;
            std::string a=new_temp("uint64_t"),b=new_temp("uint64_t");
            std::string x=ex(e->args[0]); std::string y=ex(e->args[1]);
            return "("+a+" = "+x+", "+b+" = "+y+", coax_mul_wide("+a+", "+b+"))";
          }
          if (e->byte_intrinsic == ByteIntrinsic::is_ok || e->byte_intrinsic == ByteIntrinsic::is_err) {
            std::string v = ex(e->args[0]);
            return "((" + v + ").tag == " + std::string(e->byte_intrinsic == ByteIntrinsic::is_ok ? "0u" : "1u") + ")";
          }
          if (e->byte_intrinsic >= ByteIntrinsic::add_checked) {
            // add_checked..mul_sat (spec section 9): operands once, left to right, then one helper
            intops=true;
            const bool checked=e->byte_intrinsic<=ByteIntrinsic::mul_checked;
            const Type t=checked?e->type->elem:e->type;
            static const char *const ops[]={"add","sub","mul"};
            const int op=(int)e->byte_intrinsic-(int)(checked?ByteIntrinsic::add_checked:ByteIntrinsic::add_sat);
            std::string a=new_temp(c_type(t)),b=new_temp(c_type(t));
            std::string x=ex(e->args[0]); std::string y=ex(e->args[1]);
            std::string fn=std::string("coax_")+ops[op]+(checked?"_checked_":"_sat_")+int_tag(t);
            if(!checked) return "("+a+" = "+x+", "+b+" = "+y+", "+fn+"("+a+", "+b+"))";
            std::string r=new_temp(c_type(t));
            return "("+a+" = "+x+", "+b+" = "+y+", "+fn+"("+a+", "+b+", &"+r+") ? "+sum_construct(e->type,1,r)+" : "+sum_construct(e->type,0,"")+")";
          }
          if (e->byte_intrinsic >= ByteIntrinsic::add_wrap && e->byte_intrinsic <= ByteIntrinsic::mul_wrap && e->type != &T_U32 && e->type != &T_U64) {
            // add_wrap, sub_wrap, mul_wrap on the other widths: the runtime's wrapping forms
            static const char *const ops[]={"coax_wadd_","coax_wsub_","coax_wmul_"};
            std::string a=new_temp(c_type(e->type)),b=new_temp(c_type(e->type));
            std::string x=ex(e->args[0]); std::string y=ex(e->args[1]);
            return "("+a+" = "+x+", "+b+" = "+y+", "+ops[(int)e->byte_intrinsic-(int)ByteIntrinsic::add_wrap]+int_tag(e->type)+"("+a+", "+b+"))";
          }
          if (e->byte_intrinsic >= ByteIntrinsic::add_wrap) {
            wrapping=true;
            std::string a=new_temp(c_type(e->type)),b=new_temp(c_type(e->type));
            std::string x=ex(e->args[0]); std::string y=ex(e->args[1]);
            return "("+a+" = "+x+", "+b+" = "+y+", coax_"+to_std(e->text)+(e->type==&T_U32?"_u32(":"_u64(")+a+", "+b+"))";
          }
          if (e->byte_intrinsic == ByteIntrinsic::value_barrier) barrier = true;
          if (e->byte_intrinsic == ByteIntrinsic::value_barrier)
            return std::string(e->type == &T_U32 ? "coax_value_barrier_u32(" : "coax_value_barrier_u64(") + ex(e->args[0]) + ")";
          return "coax_"+to_std(e->text)+"("+ex(e->args[0])+")";
        }
        const bool ref_of_wrapped = verification && e->intrinsic == Intrinsic::none &&
                                    e->proc && ref_of_wrapper_supported(e->proc);
        if (ref_of_wrapped) ref_of_verify = true;
        const bool rec_dec_check = !suppress_by_ref && current && e->intrinsic == Intrinsic::none && e->proc &&
                                   needs_decreases_helper(e->proc) && current->decreases.count == e->proc->decreases.count &&
                                   is_same_scc(current, e->proc) && !can_elide_call_decreases(e);
        const uint64_t rmask = (e->intrinsic == Intrinsic::none && !ref_of_wrapped) ? by_ref_mask(e->proc) : 0;
        std::vector<Operand> ops;
        std::vector<std::string> direct_ptr((size_t)e->args.count);
        std::vector<int> op_slot((size_t)e->args.count, -1);
        for (int32_t i = 0; i < e->args.count; i++) {
          const Expr *a = e->args[i];
          if (!rec_dec_check && i < 64 && ((rmask >> i) & 1u) && a->kind == ExprKind::ident && !a->constant && !lowered.count(a) && !mutant_exprs.count(a)) {
            if (is_current_ref_param(a->text)) {
              direct_ptr[(size_t)i] = local_name(a->text);
              continue;
            }
            bool safe_local = is_current_param(a->text);
            if (!safe_local) {
              safe_local = true;
              for (int32_t j = i + 1; j < e->args.count; j++)
                if (e->args[j]->effects & 1) { safe_local = false; break; }
            }
            if (safe_local) {
              direct_ptr[(size_t)i] = "(&" + local_name(a->text) + ")";
              continue;
            }
          }
          op_slot[(size_t)i] = (int)ops.size();
          ops.push_back({a, false});
        }
        const bool foreign_wrapped = e->intrinsic == Intrinsic::none && e->proc && e->proc->foreign &&
                                     e->proc->contracts.count > 0 && !verification && !opts.bpf;
        std::string name = e->intrinsic != Intrinsic::none ? math_name(e)
                         : ref_of_wrapped ? ref_of_verify_name(e->proc)
                         : foreign_wrapped ? foreign_contract_name(e->proc)
                         : (rmask ? ref_proc_name(e->proc) : proc_name(e->proc));
        bool bpf_hidden = opts.bpf && e->intrinsic == Intrinsic::none && e->proc &&
                          !e->proc->foreign && !e->proc->export_c && e->proc->bpf_sec.count == 0;
        return ordered(ops, [&](const std::vector<std::string> &t) {
          std::string pre_comma;
          std::vector<std::string> staged_vals((size_t)e->args.count);
          if (rec_dec_check) {
            for (int32_t i = 0; i < e->args.count; i++) {
              const std::string &raw = t[(size_t)op_slot[(size_t)i]];
              const bool is_temp = raw.size() > 6 && raw.compare(0, 6, "coax_t") == 0 &&
                                   raw.find_first_not_of("0123456789", 6) == std::string::npos;
              if (is_temp || trivial(e->args[i])) {
                staged_vals[(size_t)i] = raw;
              } else {
                std::string st = new_temp(c_type(e->args[i]->type));
                pre_comma += st + " = " + raw + ", ";
                staged_vals[(size_t)i] = st;
              }
            }
            pre_comma += decreases_check_name(e->proc) + "(";
            for (int32_t i = 0; i < e->args.count; i++) {
              if (i) pre_comma += ", ";
              pre_comma += staged_vals[(size_t)i];
            }
            for (int32_t di = 0; di < current->decreases.count; di++) {
              if (e->args.count || di) pre_comma += ", ";
              pre_comma += "coax_pdec_" + std::to_string(di);
            }
            pre_comma += ", " + std::to_string(e->loc.line) + "), ";
          }
          std::string s = name + "(";
          for (int32_t i = 0; i < e->args.count; i++) {
            if (i) s += ", ";
            if (!direct_ptr[(size_t)i].empty()) {
              s += direct_ptr[(size_t)i];
            } else {
              const std::string &v = rec_dec_check ? staged_vals[(size_t)i] : t[(size_t)op_slot[(size_t)i]];
              if (i < 64 && ((rmask >> i) & 1u)) {
                const bool is_temp = v.size() > 6 && v.compare(0, 6, "coax_t") == 0 &&
                                     v.find_first_not_of("0123456789", 6) == std::string::npos;
                const std::string ty = c_type(e->args[i]->type);
                if (is_temp) s += "(&" + v + ")";
                else if (v == "((" + ty + "){0})") s += "((const " + ty + "[1]){0})";
                else s += "((const " + ty + "[1]){" + v + "})";
              } else {
                s += v;
              }
            }
          }
          if (ref_of_wrapped) s += std::string(e->args.count ? ", " : "") + std::to_string(e->loc.line);
          if (bpf_hidden) s += std::string(e->args.count ? ", " : "") + "coax_bpf_fault";
          return pre_comma.empty() ? (s + ")") : ("(" + pre_comma + s + "))");
        });
      }
      case ExprKind::sum: case ExprKind::some:
        return sum_construct(e->type,e->sum_variant,e->lhs ? ex(e->lhs) : "");
      case ExprKind::null_: return sum_construct(e->type,0,"");
      case ExprKind::try_: case ExprKind::or_else: return lower_control(e);
      case ExprKind::unary:
        if (e->op == Tok::bang) return "(!" + ex(e->lhs) + ")";
        if (is_float(e->type)) {
          // A negative literal operand (a folded negative constant) would make
          // `--`, C's decrement token (#13570); a space keeps them apart.
          const std::string x = ex(e->lhs);
          return (!x.empty() && x[0] == '-' ? "(- " : "(-") + x + ")";
        }
        if (opts.wrapping) return "coax_wneg_" + int_tag(e->type) + "(" + ex(e->lhs) + ")";
        if (can_elide_expr(e)) {
          std::string ux = ex(e->lhs);
          std::string ct = c_type(e->type), ut = unsigned_int_c_type(e->type);
          return "((" + ct + ")((" + ut + ")0 - (" + ut + ")(" + ux + ")))";
        }
        return "coax_neg_" + int_tag(e->type) + "(" + ex(e->lhs) + ", " + line + ")";
      case ExprKind::binary: return binary(e);
      case ExprKind::field:
        if(e->lhs->type->physical) return ex(e->lhs);
        if (e->field_index == -2) {
          Type lt = e->lhs->type;
          if (lt->kind == TypeKind::array) {
            std::string n = "INT64_C(" + std::to_string(lt->length) + ")";
            return has_call(e->lhs) ? "((void)(" + ex(e->lhs) + "), " + n + ")" : n;
          }
          return "(" + ex(e->lhs) + ").count";
        }
        if (!suppress_by_ref && e->lhs->kind == ExprKind::ident && !e->lhs->constant && is_current_ref_param(e->lhs->text) && !lowered.count(e->lhs) && !mutant_exprs.count(e->lhs))
          return local_name(e->lhs->text) + "->" + to_std(e->text);
        return "(" + ex(e->lhs) + ")." + to_std(e->text);
      case ExprKind::index: {
        Type lt = e->lhs->type;
        if (!unchecked.empty() && unchecked.count(e)) {
          std::string at = plain_index(e->rhs);
          std::string object = ex(e->lhs);
          return "(" + object + (lt->kind == TypeKind::view ? ").data[" : ").e[") + at + "]";
        }
        if (can_elide_expr(e)) {
          if (lt == &T_STRING) {
            return ordered({{e->lhs, false}, {e->rhs, false}}, [&](const std::vector<std::string> &t) {
              return "((uint8_t)((" + t[0] + ").data[(int64_t)(" + t[1] + ")]))";
            });
          }
          if (lt->kind == TypeKind::view) {
            return ordered({{e->lhs, false}, {e->rhs, false}}, [&](const std::vector<std::string> &t) {
              return "((" + t[0] + ").data[(int64_t)(" + t[1] + ")])";
            }, is_place(e));
          }
          return ordered({{e->lhs, is_place(e->lhs)}, {e->rhs, false}}, [&](const std::vector<std::string> &t) {
            return "(" + t[0] + ").e[(int64_t)(" + t[1] + ")]";
          }, is_place(e));
        }
        if (lt == &T_STRING)
          return ordered({{e->lhs, false}, {e->rhs, false}}, [&](const std::vector<std::string> &t) {
            return "coax_byte(" + t[0] + ", " + t[1] + ", " + line + ")";
          });
        if (lt->kind == TypeKind::view) {
          if (opts.bpf) {
            std::string vt = new_temp(c_type(lt));
            std::string vexpr = ex(e->lhs);
            this->line(vt + " = " + vexpr + ";");
            std::string it = new_temp("int64_t");
            std::string iexpr = ex(e->rhs);
            this->line(it + " = (int64_t)(" + iexpr + ");");
            this->line("if (!" + vt + ".data || " + it + " < 0 || " + it + " >= " + vt + ".count) { *coax_bpf_fault = 1; goto coax_bpf_fail; }");
            bpf_fail_used = true;
            return "(" + vt + ".data[" + it + "])";
          }
          return ordered({{e->lhs, false}, {e->rhs, false}}, [&](const std::vector<std::string> &t) {
            return "(*coax_elem_" + tag(lt) + "(" + t[0] + ", " + t[1] + ", " + line + "))";
          }, true);
        }
        return ordered({{e->lhs, is_place(e->lhs)}, {e->rhs, false}}, [&](const std::vector<std::string> &t) {
          return "(" + t[0] + ").e[coax_index(" + t[1] + ", " + std::to_string(lt->length) + ", " + line + ")]";
        }, is_place(e));
      }
      case ExprKind::slice: {
        Type lt = e->lhs->type;
        std::vector<Operand> ops = {{e->lhs, lt->kind == TypeKind::array, e->type->kind==TypeKind::view && e->type->length==1}};
        if (e->rhs) { ops.push_back({e->rhs, false}); ops.push_back({e->third, false}); }
        return ordered(ops, [&](const std::vector<std::string> &t) {
          std::string lo = e->rhs ? "(int64_t)(" + t[1] + ")" : "0", hi;
          if (e->rhs && can_elide_expr(e)) {
            std::string lo_t = new_temp("int64_t"), hi_t = new_temp("int64_t");
            std::string hi_v = "(int64_t)(" + t[2] + ")";
            if (lt == &T_STRING) {
              std::string sv = new_temp("coax_string");
              return "(" + sv + " = " + t[0] + ", " + lo_t + " = " + lo + ", " + hi_t + " = " + hi_v +
                     ", ((coax_string){" + sv + ".data + " + lo_t + ", " + hi_t + " - " + lo_t + "}))";
            }
            if (lt->kind == TypeKind::view) {
              std::string sv = new_temp(c_type(lt));
              return "(" + sv + " = " + t[0] + ", " + lo_t + " = " + lo + ", " + hi_t + " = " + hi_v +
                     ", ((" + c_type(lt) + "){" + sv + ".data + " + lo_t + ", " + hi_t + " - " + lo_t + "}))";
            }
            return "(" + lo_t + " = " + lo + ", " + hi_t + " = " + hi_v +
                   ", ((" + c_type(e->type) + "){(" + t[0] + ").e + " + lo_t + ", " + hi_t + " - " + lo_t + "}))";
          }
          if (lt == &T_STRING) {
            hi = e->rhs ? "(int64_t)(" + t[2] + ")" : "-1";
            return e->rhs ? "coax_substr(" + t[0] + ", " + lo + ", " + hi + ", " + line + ")" : t[0];
          }
          if (lt->kind == TypeKind::view) {
            if (!e->rhs) return t[0];
            return "coax_reslice_" + tag(lt) + "(" + t[0] + ", " + lo + ", (int64_t)(" + t[2] + "), " + line + ")";
          }
          std::string n = std::to_string(lt->length);
          hi = e->rhs ? "(int64_t)(" + t[2] + ")" : n;
          return "coax_mkview_" + tag(e->type) + "((" + t[0] + ").e, " + n + ", " + lo + ", " + hi + ", " + line + ")";
        });
      }
      case ExprKind::struct_lit: {
        if(e->type->physical) return e->fields.count ? ex(e->fields[0].value) : zero_value(e->type->physical);
        const StructDecl *d = e->type->struct_decl;
        std::vector<Operand> ops;
        for (const FieldInit &fi : e->fields) ops.push_back({fi.value, false});
        return ordered(ops, [&](const std::vector<std::string> &t) {
          std::string s = "((" + c_type(e->type) + "){";
          bool first = true;
          for (int32_t k = 0; k < d->fields.count; k++) {
            const Field &f = d->fields[k];
            std::string value;
            for (int32_t i = 0; i < e->fields.count; i++)
              if (e->fields[i].field == k) value = t[(size_t)i];
            if (value.empty()) {
              if (f.init) value = ex(f.init);
              else if (needs_init(f.type)) value = zero_value(f.type);
              else continue;  // a compound literal zeroes what it does not name
            }
            s += (first ? "." : ", .") + to_std(f.name) + " = " + value;
            first = false;
          }
          if (first) s += "0";
          s += "})";
          if (!opts.bpf && type_has_struct_invariant(e->type))
            return "coax_inv_" + tag(e->type) + "(" + s + ")";
          return s;
        });
      }
      case ExprKind::array_lit: {
        std::vector<Operand> ops;
        for (const Expr *a : e->args) ops.push_back({a, false});
        return ordered(ops, [&](const std::vector<std::string> &t) {
          std::string s = "((" + c_type(e->type) + "){{";
          for (size_t i = 0; i < t.size(); i++) s += (i ? ", " : "") + t[i];
          return s + "}})";
        });
      }
      case ExprKind::cast: return cast(e);
      case ExprKind::ifx: {
        // Emit operands in source order: the operands of + are unsequenced, and
        // each ex() may number temporaries, so GCC and Clang would differ.
        std::string c = ex(e->lhs); std::string a = ex(e->rhs); std::string b = ex(e->third);
        return "(" + c + " ? " + a + " : " + b + ")";
      }
    }
    return "0";
  }

  std::string binary(const Expr *e) {
    Type t = e->lhs->type;
    std::string line = std::to_string(e->loc.line);
    if(t->kind==TypeKind::optional){
      // Coax admits only optional/null equality here, never payload equality.
      std::string a=new_temp(c_type(t)),b=new_temp(c_type(t));
      std::string left=ex(e->lhs);std::string right=ex(e->rhs);
      return "("+a+" = "+left+", "+b+" = "+right+", (("+a+".tag >= 2 || "+b+".tag >= 2) ? (coax_trap(\"invalid sum tag\", "+line+"), 0) : ("+a+".tag"+(e->op==Tok::noteq?" != ":" == ")+b+".tag)))";
    }
    if (is_int(t)) {
      switch (e->op) {
        case Tok::plus: return arith("add", e);
        case Tok::minus: return arith("sub", e);
        case Tok::star: return arith("mul", e);
        case Tok::slash: return arith("div", e);
        case Tok::percent: return arith("mod", e);
        case Tok::shl: case Tok::shr: {
          if (force_elide_bin || can_elide_expr(e)) {
            std::string ct = c_type(t);
            return ordered({{e->lhs, false}, {e->rhs, false}}, [&](const std::vector<std::string> &x) {
              if (e->op == Tok::shl) return "((" + ct + ")((uint64_t)(" + x[0] + ") << (int64_t)(" + x[1] + ")))";
              return "((" + ct + ")((" + ct + ")(" + x[0] + ") >> (int64_t)(" + x[1] + ")))";
            });
          }
          std::string fn = std::string(e->op == Tok::shl ? "coax_shl_" : "coax_shr_") + int_tag(t);
          return ordered({{e->lhs, false}, {e->rhs, false}}, [&](const std::vector<std::string> &x) {
            return fn + "(" + x[0] + ", (int64_t)(" + x[1] + "), " + line + ")";
          });
        }
        default: break;
      }
    }
    if (t == &T_STRING && (e->op == Tok::eqeq || e->op == Tok::noteq))
      return ordered({{e->lhs, false}, {e->rhs, false}}, [&](const std::vector<std::string> &x) {
        return std::string(e->op == Tok::noteq ? "(!" : "(") + "coax_string_eq(" + x[0] + ", " + x[1] + "))";
      });
    const char *op = "";
    switch (e->op) {
      case Tok::plus: op = " + "; break;
      case Tok::minus: op = " - "; break;
      case Tok::star: op = " * "; break;
      case Tok::slash: op = " / "; break;
      case Tok::amp: op = " & "; break;
      case Tok::pipe: op = " | "; break;
      case Tok::caret: op = " ^ "; break;
      case Tok::eqeq: op = " == "; break;
      case Tok::noteq: op = " != "; break;
      case Tok::lt: op = " < "; break;
      case Tok::le: op = " <= "; break;
      case Tok::gt: op = " > "; break;
      case Tok::ge: op = " >= "; break;
      case Tok::andand: op = " && "; break;
      case Tok::oror: op = " || "; break;
      default: break;
    }
    if (e->op == Tok::andand || e->op == Tok::oror) {
      // Left operand first: ex() numbers temporaries, and + leaves the order unspecified.
      std::string l = ex(e->lhs); std::string r = ex(e->rhs);
      return "(" + l + op + r + ")";
    }
    bool bits = e->op == Tok::amp || e->op == Tok::pipe || e->op == Tok::caret;
    return ordered({{e->lhs, false}, {e->rhs, false}}, [&](const std::vector<std::string> &x) {
      std::string s = "(" + x[0] + op + x[1] + ")";
      return bits ? "((" + c_type(e->type) + ")" + s + ")" : s;
    });
  }

  // ---- print: split the checked format at compile time ----

  std::string show_call(Type t, const std::string &v, bool top) {
    if(t->physical) return show_call(t->physical,v,top);
    switch (t->kind) {
      case TypeKind::integer: return t->is_signed ? "coax_print_int(" + v + ")" : "coax_print_uint(" + v + ")";
      case TypeKind::floating: return "coax_print_float(" + v + (t == &T_F32 ? ", 1)" : ", 0)");
      case TypeKind::bool_: return "coax_print_bool(" + v + ")";
      case TypeKind::string_: return top ? "coax_put(" + v + ")" : "coax_show_string(" + v + ")";
      case TypeKind::enum_: return "coax_show_" + tag(t) + "(" + v + ")";
      default: return "coax_show_" + tag(t) + "(&" + v + ")";
    }
  }

  void print(const Expr *e) {
    Str fmt = e->args[0]->text;
    std::vector<std::string> values;
    bool all_trivial = true;
    for (int32_t i = 1; i < e->args.count; i++) all_trivial = all_trivial && trivial(e->args[i]);
    std::vector<const Expr *> staged;
    for(int32_t i=1;i<e->args.count;i++)if(control(e->args[i])){
      for(int32_t k=1;k<e->args.count;k++){lowered[e->args[k]]=capture(e->args[k]);staged.push_back(e->args[k]);}
      break;
    }
    line_start();
    out += "{";
    for (int32_t i = 1; i < e->args.count; i++) {
      const Expr *a = e->args[i];
      bool aggregate = is_aggregate(a->type) || a->type->kind == TypeKind::view;
      if ((all_trivial && !aggregate) || (all_trivial && is_place(a))) {
        values.push_back(ex(a));
      } else {
        // Every value is computed, in order, before anything is written.
        std::string t = "coax_a" + std::to_string(i);
        out += " " + c_type(a->type) + " " + t + " = " + ex(a) + ";";
        values.push_back(t);
      }
    }
    int32_t run = 0;
    size_t next = 0;
    auto flush = [&](int32_t upto) {
      if (upto > run) out += " coax_put(COAX_STR(" + c_string_text(Str{fmt.data + run, upto - run}) + ", " +
                             std::to_string(upto - run) + "));";
    };
    for (int32_t i = 0; i < fmt.count; i++) {
      if (fmt.data[i] != '%') continue;
      if (i + 1 < fmt.count && fmt.data[i + 1] == '%') {
        flush(i + 1);  // keep one '%'
        i++;
        run = i + 1;
        continue;
      }
      flush(i);
      run = i + 1;
      const Expr *a = e->args[(int32_t)next + 1];
      out += " " + show_call(a->type, values[next], true) + ";";
      next++;
    }
    flush(fmt.count);
    out += " }\n";
    for(const Expr *a:staged)lowered.erase(a);
  }

  // ---- statements ----

  std::string transaction_failure(Type type,const std::string &value) {
    if(type->kind!=TypeKind::result&&type->kind!=TypeKind::optional)return "0";
    return "coax_txr_abort("+std::string(type->kind==TypeKind::result?"1":"2")+", "+value+".tag, 1)";
  }
  void emit_lease_release(const Expr *rel) {
    if (!rel) return;
    std::string r = ex(rel);
    if (rel->type && rel->type != &T_VOID) line("(void)(" + r + ");");
    else line(r + ";");
  }
  void bpf_check_fault() {
    if (!opts.bpf) return;
    line("if (*coax_bpf_fault) goto coax_bpf_fail;");
    bpf_fail_used = true;
  }
  std::string bpf_fail_value(Type t) {
    if (!t || t == &T_VOID) return "";
    if (t == &T_BOOL) return "false";
    if (is_int(t)) return t->is_signed ? "(" + c_type(t) + ")-1" : "(" + c_type(t) + ")0";
    if (t->kind == TypeKind::enum_) return "(" + c_type(t) + ")0";
    return "((" + c_type(t) + "){0})";
  }
  void emit_defers_from(size_t depth,const std::string &failure="0") {
    for (size_t s = defers.size(); s-- > depth;){
      for (size_t i = defers[s].size(); i-- > 0;) stmt(defers[s][i]);
      auto lr = lease_releases.find(s);
      if (lr != lease_releases.end()) emit_lease_release(lr->second);
      auto tx=transaction_scopes.find(s);if(tx!=transaction_scopes.end())line("coax_tx_close(&"+tx->second+", "+failure+");");
    }
  }

  bool any_defers_from(size_t depth) {
    for (size_t s = depth; s < defers.size(); s++)
      if (!defers[s].empty()||transaction_scopes.count(s)||lease_releases.count(s)) return true;
    return false;
  }

  void block_body(const Stmt *s, const std::vector<std::string> &prelude = {}) {
    const size_t local_mark=transaction_locals.size();
    line("{");
    indent++;
    for (const std::string &p : prelude) line(p);
    defers.push_back({});
    for (const Stmt *c : s->body) {
      if (c->kind == StmtKind::defer) defers.back().push_back(c->then_);
      else stmt(c);
    }
    // Normal exit: cleanup in reverse registration order.
    std::vector<const Stmt *> mine = defers.back();
    defers.pop_back();
    for (size_t i = mine.size(); i-- > 0;) stmt(mine[i]);
    transaction_locals.resize(local_mark);
    indent--;
    line("}");
  }

  static Tok compound_op(Tok op) {
    switch (op) {
      case Tok::plus_equal: return Tok::plus;
      case Tok::minus_equal: return Tok::minus;
      case Tok::star_equal: return Tok::star;
      case Tok::slash_equal: return Tok::slash;
      case Tok::percent_equal: return Tok::percent;
      case Tok::amp_equal: return Tok::amp;
      case Tok::pipe_equal: return Tok::pipe;
      case Tok::caret_equal: return Tok::caret;
      case Tok::shl_equal: return Tok::shl;
      case Tok::shr_equal: return Tok::shr;
      default: return Tok::eof;
    }
  }

  // Large struct values are built where they are stored (#13735). A struct
  // literal of a large type as a compound literal is a temporary as big as
  // the type on the stack, and coax_init_T returns another copy by value: a
  // reset of a megabyte state overflowed iOS's 1 MB main thread. Small types
  // keep the by-value form, which reads better and costs nothing.
  static constexpr int32_t kInPlaceBytes = 4096;
  bool in_place_type(Type t) const {
    if (opts.bpf) return false;
    const int32_t limit = opts.freestanding ? 64 : kInPlaceBytes;
    return !t->physical && (t->kind == TypeKind::struct_ || t->kind == TypeKind::array) && t->size >= limit;
  }
  bool in_place_lit(const Expr *e) const {
    return e && e->kind == ExprKind::struct_lit && in_place_type(e->type) && !control(e);
  }
  // Writes t's zeros and declared defaults over *ptr.
  std::string clear_in_place(Type t, const std::string &ptr) {
    return needs_init(t) ? "coax_initp_" + tag(t) + "(" + ptr + ");"
                         : std::string(opts.freestanding ? "coax_fs_memset(" : "memset(") + ptr + ", 0, sizeof *(" + ptr + "));";
  }
  // Stores struct literal e into *ptr, a stable pointer expression. The
  // explicit values are evaluated first, in source order, since they may
  // read the place; then the place takes the defaults and each value. A
  // literal or a scalar local cannot read the place, so it needs no temporary.
  void build_in_place(const std::string &ptr, const Expr *e) {
    const StructDecl *d = e->type->struct_decl;
    std::vector<std::string> values;
    for (const FieldInit &fi : e->fields) {
      const Expr *v = fi.value;
      Type vt = v->type;
      bool scalar = vt && (vt->kind == TypeKind::integer || vt->kind == TypeKind::floating || vt->kind == TypeKind::bool_ ||
                           vt->kind == TypeKind::enum_ || vt->kind == TypeKind::string_);
      bool stable = v->kind == ExprKind::int_lit || v->kind == ExprKind::float_lit || v->kind == ExprKind::bool_lit ||
                    v->kind == ExprKind::string_lit || v->kind == ExprKind::enum_value || (v->kind == ExprKind::ident && scalar);
      values.push_back(stable ? ex(v) : capture(v));
    }
    line(clear_in_place(e->type, ptr));
    for (size_t i = 0; i < values.size(); i++)
      line("(" + ptr + ")->" + to_std(d->fields[e->fields[(int32_t)i].field].name) + " = " + values[i] + ";");
    if (!opts.bpf && type_has_struct_invariant(e->type))
      line("(void)coax_inv_" + tag(e->type) + "(*(" + ptr + "));");
  }

  void assign(const Stmt *s) {
    const Expr *target = s->target;
    if (s->op == Tok::equal && in_place_lit(s->expr) && !control(target)) {
      std::string p;
      if (target->kind == ExprKind::ident) p = "&(" + ex(target) + ")";
      else { p = new_temp(pointer_type(target)); line(p + " = &(" + ex(target) + ");"); }
      build_in_place(p, s->expr);
      return;
    }
    if (s->op == Tok::equal) {
      if (opts.bpf) {
        std::string p = new_temp(pointer_type(target));
        std::string lhs_e = ex(target);
        line(p + " = &(" + lhs_e + ");");
        bpf_check_fault();
        std::string rhs_e = ex(s->expr);
        std::string v = new_temp(c_type(s->expr->type));
        line(v + " = " + rhs_e + ";");
        bpf_check_fault();
        line("*" + p + " = " + v + ";");
        return;
      }
      bool order = control(target) || control(s->expr) || lowering_place_first(target, s->expr, policy());
      if (!order) {
        // Same order as the C the old emitter produced under Clang: target, then value.
        std::string to = ex(target); std::string value = ex(s->expr);
        line(to + " = " + value + ";");
      } else {
        // The place first, then the value (spec §7.3).
        std::string p = new_temp(pointer_type(target));
        line(p + " = &(" + ex(target) + ");");
        line("*" + p + " = " + ex(s->expr) + ";");
      }
      return;
    }
    if (opts.bpf) {
      std::string p = new_temp(pointer_type(target));
      std::string v = new_temp(c_type(s->expr->type));
      std::string lhs_e = ex(target);
      line(p + " = &(" + lhs_e + ");");
      bpf_check_fault();
      std::string rhs_e = ex(s->expr);
      line(v + " = " + rhs_e + ";");
      bpf_check_fault();
      Expr place{}, value{}, bin{};
      place.kind = ExprKind::ident; place.type = target->type;
      value.kind = ExprKind::ident; value.type = s->expr->type;
      bin.kind = ExprKind::binary; bin.loc = s->loc; bin.type = target->type; bin.op = compound_op(s->op);
      std::string marker_a = "\x01", marker_b = "\x02";
      place.text = Str{marker_a.c_str(), 1}; value.text = Str{marker_b.c_str(), 1};
      bin.lhs = &place; bin.rhs = &value;
      std::string text = binary(&bin);
      std::string a = local_name(place.text), b = local_name(value.text);
      for (size_t at; (at = text.find(a)) != std::string::npos;) text.replace(at, a.size(), "(*" + p + ")");
      for (size_t at; (at = text.find(b)) != std::string::npos;) text.replace(at, b.size(), v);
      std::string r = new_temp(c_type(target->type));
      line(r + " = " + text + ";");
      bpf_check_fault();
      line("*" + p + " = " + r + ";");
      return;
    }
    // x op= v: the place is evaluated once, then v, then the update.
    Expr place{}, value{}, bin{};
    bool direct = !control(target) && !control(s->expr) && !lowering_compound_staged(target, s->expr, policy());
    std::string p, v;
    if (!direct) {
      p = new_temp(pointer_type(target));
      v = new_temp(c_type(s->expr->type));
      line(p + " = &(" + ex(target) + ");");
      line(v + " = " + ex(s->expr) + ";");
    }
    // Build `place op value` as a binary node over stand-in identifiers.
    place.kind = ExprKind::ident;
    place.type = target->type;
    value.kind = ExprKind::ident;
    value.type = s->expr->type;
    bin.kind = ExprKind::binary;
    bin.loc = s->loc;
    bin.type = target->type;
    bin.op = compound_op(s->op);
    std::string target_text = direct ? ex(target) : "(*" + p + ")";
    std::string marker_a = "\x01", marker_b = "\x02";
    place.text = Str{marker_a.c_str(), 1};
    value.text = Str{marker_b.c_str(), 1};
    bin.lhs = &place;
    bin.rhs = direct ? s->expr : &value;
    const bool prev_force_elide = force_elide_bin;
    force_elide_bin = can_elide_assign(s);
    std::string text = binary(&bin);
    force_elide_bin = prev_force_elide;
    // Replace the stand-ins with the real C text.
    std::string a = local_name(place.text), b = local_name(value.text);
    for (size_t at; (at = text.find(a)) != std::string::npos;) text.replace(at, a.size(), target_text);
    for (size_t at; (at = text.find(b)) != std::string::npos;) text.replace(at, b.size(), v);
    line(target_text + " = " + text + ";");
  }

  void emit_parallel_for(const Stmt *s) {
    if (!s || s->body.count < 2) return;
    parallel_for_used = true;
    const int32_t pf_id = pf_helper_seq++;
    const std::string ctx_ty = "coax_pf_ctx_" + (current ? proc_name(current) : std::string("fn")) + "_" + std::to_string(pf_id);
    const std::string fn_nm = "coax_pf_worker_" + (current ? proc_name(current) : std::string("fn")) + "_" + std::to_string(pf_id);

    std::unordered_set<std::string> inner_names;
    for (const Stmt *vs : s->body)
      if (vs && vs->name.count) inner_names.insert(to_std(vs->name));
    std::function<void(const Stmt *)> collect_inner = [&](const Stmt *st) {
      if (!st) return;
      if (st->kind == StmtKind::var || st->kind == StmtKind::for_range || st->kind == StmtKind::for_each || st->kind == StmtKind::lease_) {
        if (st->name.count) inner_names.insert(to_std(st->name));
        if (st->name2.count) inner_names.insert(to_std(st->name2));
      }
      if (st->kind == StmtKind::parallel_for) {
        for (const Stmt *vs : st->body)
          if (vs && vs->name.count) inner_names.insert(to_std(vs->name));
      }
      for (const Stmt *ch : st->body) collect_inner(ch);
      collect_inner(st->then_);
      collect_inner(st->else_);
      for (const SwitchCase *arm : st->cases) {
        if (arm->binding && arm->binding->name.count) inner_names.insert(to_std(arm->binding->name));
        collect_inner(arm->body);
      }
    };
    collect_inner(s->then_);

    std::vector<std::pair<Str, Type>> captures;
    std::unordered_set<std::string> seen_caps;
    std::function<void(const Expr *)> scan_caps_e = [&](const Expr *e) {
      if (!e) return;
      if (e->kind == ExprKind::ident && !e->constant && e->type && e->type->kind != TypeKind::invalid) {
        std::string nm = to_std(e->text);
        if (!inner_names.count(nm) && seen_caps.insert(nm).second) {
          captures.push_back({e->text, e->type});
        }
      }
      scan_caps_e(e->lhs);
      scan_caps_e(e->rhs);
      scan_caps_e(e->third);
      for (const Expr *a : e->args) scan_caps_e(a);
      for (const FieldInit &f : e->fields) scan_caps_e(f.value);
    };
    std::function<void(const Stmt *)> scan_caps_s = [&](const Stmt *st) {
      if (!st) return;
      scan_caps_e(st->expr);
      scan_caps_e(st->expr2);
      scan_caps_e(st->target);
      for (const Expr *d : st->decreases) scan_caps_e(d);
      for (const ContractClause &inv : st->invariants) scan_caps_e(inv.expr);
      for (const Stmt *ch : st->body) scan_caps_s(ch);
      scan_caps_s(st->then_);
      scan_caps_s(st->else_);
      for (const SwitchCase *arm : st->cases) {
        scan_caps_e(arm->enum_pattern);
        scan_caps_s(arm->body);
      }
    };
    scan_caps_s(s->then_);

    const Type idx_ty = s->expr->type;
    const Type view_ty = s->type;

    // Emit worker body into saved buffer so temporaries and defers stay isolated to the worker function.
    std::string saved_out = std::move(out);
    std::vector<std::string> saved_temps = std::move(temps);
    auto saved_lowered = std::move(lowered);
    auto saved_defers = std::move(defers);
    auto saved_tx_locals = transaction_locals;
    const int32_t saved_indent = indent;
    const uint64_t saved_ref_mask = current_ref_mask;
    const bool saved_ret_temp = ret_temp;

    out.clear();
    temps.clear();
    lowered.clear();
    defers.clear();
    current_ref_mask = 0;
    ret_temp = false;
    indent = 2;
    stmt(s->then_);
    std::string worker_inner_body = std::move(out);
    std::vector<std::string> worker_temps = std::move(temps);

    out = std::move(saved_out);
    temps = std::move(saved_temps);
    lowered = std::move(saved_lowered);
    defers = std::move(saved_defers);
    transaction_locals = std::move(saved_tx_locals);
    indent = saved_indent;
    current_ref_mask = saved_ref_mask;
    ret_temp = saved_ret_temp;

    std::string helper = "\ntypedef struct {\n  uint64_t lo_bits;\n  int64_t n_items;\n  " + c_type(view_ty) + " out_view;\n";
    for (const auto &[cn, ct] : captures) {
      helper += "  " + c_type(ct) + " cap_" + to_std(cn) + ";\n";
    }
    helper += "} " + ctx_ty + ";\n";
    helper += "static void " + fn_nm + "(const void *coax_pf_raw, int64_t coax_pf_wlo, int64_t coax_pf_whi) {\n";
    helper += "  const " + ctx_ty + " *coax_pf_c = (const " + ctx_ty + " *)coax_pf_raw;\n";
    for (const auto &[cn, ct] : captures) {
      helper += "  const " + c_type(ct) + " " + local_name(cn) + " = coax_pf_c->cap_" + to_std(cn) + ";\n";
      helper += "  (void)" + local_name(cn) + ";\n";
    }
    helper += "  const int64_t coax_pf_tot = coax_pf_c->out_view.count;\n";
    helper += "  const int64_t coax_pf_base = coax_pf_tot / coax_pf_c->n_items;\n";
    helper += "  const int64_t coax_pf_rem = coax_pf_tot % coax_pf_c->n_items;\n";
    helper += "  for (int64_t coax_pf_k = coax_pf_wlo; coax_pf_k < coax_pf_whi; coax_pf_k++) {\n";
    helper += "    const int64_t coax_pf_elo = coax_pf_k < coax_pf_rem ? (coax_pf_k * coax_pf_base + coax_pf_k) : (coax_pf_k * coax_pf_base + coax_pf_rem);\n";
    helper += "    const int64_t coax_pf_ehi = coax_pf_k < coax_pf_rem ? (coax_pf_elo + coax_pf_base + 1) : (coax_pf_elo + coax_pf_base);\n";
    helper += "    const " + c_type(idx_ty) + " " + local_name(s->body[0]->name) + " = (" + c_type(idx_ty) + ")(coax_pf_c->lo_bits + (uint64_t)coax_pf_k);\n";
    helper += "    " + c_type(view_ty) + " " + local_name(s->body[1]->name) + " = { coax_pf_c->out_view.data + coax_pf_elo, coax_pf_ehi - coax_pf_elo };\n";
    helper += "    (void)" + local_name(s->body[0]->name) + "; (void)" + local_name(s->body[1]->name) + ";\n";
    for (const std::string &wt : worker_temps) helper += "    " + wt + "\n";
    helper += worker_inner_body;
    helper += "  }\n}\n";
    pf_helper_fns += helper;

    // Emit invocation at the parallel_for statement site (strictly 1 ex() per statement).
    std::string lo_c = ex(s->expr);
    std::string hi_c = ex(s->expr2);
    std::string out_c = ex(s->target);
    const std::string ln_s = std::to_string(source_point(file->src, s->loc).loc.line);
    line("{");
    indent++;
    line("const " + c_type(idx_ty) + " coax_pf_lo = " + lo_c + ";");
    line("const " + c_type(idx_ty) + " coax_pf_hi = " + hi_c + ";");
    line(c_type(view_ty) + " coax_pf_out = " + out_c + ";");
    if (idx_ty->is_signed) {
      line("if ((int64_t)coax_pf_hi < (int64_t)coax_pf_lo || ((uint64_t)(int64_t)coax_pf_hi - (uint64_t)(int64_t)coax_pf_lo) > (uint64_t)INT64_MAX) coax_trap(\"parallel_for range has hi < lo or exceeds s64::MAX\", " + ln_s + ");");
      line("const int64_t coax_pf_n = (int64_t)((uint64_t)(int64_t)coax_pf_hi - (uint64_t)(int64_t)coax_pf_lo);");
    } else {
      line("if ((uint64_t)coax_pf_hi < (uint64_t)coax_pf_lo || ((uint64_t)coax_pf_hi - (uint64_t)coax_pf_lo) > (uint64_t)INT64_MAX) coax_trap(\"parallel_for range has hi < lo or exceeds s64::MAX\", " + ln_s + ");");
      line("const int64_t coax_pf_n = (int64_t)((uint64_t)coax_pf_hi - (uint64_t)coax_pf_lo);");
    }
    line("if (coax_pf_n > 0) {");
    indent++;
    line(ctx_ty + " coax_pf_ctx;");
    line("coax_pf_ctx.lo_bits = (uint64_t)coax_pf_lo;");
    line("coax_pf_ctx.n_items = coax_pf_n;");
    line("coax_pf_ctx.out_view = coax_pf_out;");
    for (const auto &[cn, ct] : captures) {
      (void)ct;
      const std::string src_val = is_current_ref_param(cn) ? ("(*" + local_name(cn) + ")") : local_name(cn);
      line("coax_pf_ctx.cap_" + to_std(cn) + " = " + src_val + ";");
    }
    line("coax_pf_run(" + fn_nm + ", &coax_pf_ctx, coax_pf_n, " + (s->has_stack_bound ? "1" : "0") + ", INT64_C(" + std::to_string(s->stack_bound) + "));");
    indent--;
    line("}");
    indent--;
    line("}");
  }

  void stmt(const Stmt *s) {
    if (!mutant_stmts.empty() && s != mutant_inner) {
      auto sites = mutant_stmts.find(s);
      if (sites != mutant_stmts.end() && (s->kind == StmtKind::assign || s->kind == StmtKind::expr)) { mutant_stmt(s, sites->second); return; }
    }
    struct Restore {Loc &target;Loc old;~Restore(){target=old;}} restore{debug_location,debug_location};
    debug_location=s->loc;
    switch (s->kind) {
      case StmtKind::transaction_: {
        transactions=true;
        std::string context="coax_tx_"+std::to_string(temp_count++);
        line("{");indent++;line("coax_tx_context "+context+" = {0};");
        std::set<std::string> captured;
        size_t tx_fixed_vars = 0, tx_view_vars = 0;
        int64_t tx_fixed_bytes = 0;
        for(size_t i=transaction_locals.size();i-->0;){
          const auto &local=transaction_locals[i];
          const std::string name=local_name(local.name),where=std::to_string(s->loc.line);
          if(!captured.insert(name).second||!local.initialized)continue;
          if(local.writable){
            line("coax_tx_save(&"+context+", &"+name+", 1, sizeof("+name+"), "+where+", NULL);");
            tx_fixed_vars++;
            tx_fixed_bytes += local.type ? local.type->size : 0;
          }
          if(transaction_views(local.type)){
            line(transaction_capture_name(local.type)+"(&"+context+", &"+name+", "+where+");");
            tx_view_vars++;
          }
        }
        if (opts.notes && !check_binary && file && file->src) {
          const std::string tproc = current ? to_std(current->name) : "";
          const std::string detail = tx_view_vars > 0
              ? "#transaction captures " + std::to_string(tx_fixed_vars) + " local(s) (" + std::to_string(tx_fixed_bytes) +
                    " fixed bytes) plus " + std::to_string(tx_view_vars) + " dynamic view backing buffer(s)"
              : "#transaction captures " + std::to_string(tx_fixed_vars) + " local(s) (" + std::to_string(tx_fixed_bytes) +
                    " fixed inline bytes, 0 dynamic view allocations)";
          emit_opt_note(file->src, s->loc, "N0301", "transaction", tproc, detail);
        }
        const size_t scope=defers.size();defers.push_back({});transaction_scopes.emplace(scope,context);
        stmt(s->then_);
        line("coax_tx_close(&"+context+", 0);");
        transaction_scopes.erase(scope);defers.pop_back();indent--;line("}");break;
      }
      case StmtKind::lease_: {
        const size_t local_mark = transaction_locals.size();
        line("{");
        indent++;
        std::string acq = ex(s->expr);
        line(c_type(s->type) + " " + local_name(s->name) + " = " + acq + ";");
        if (opts.bpf) bpf_check_fault();
        const size_t scope = defers.size();
        defers.push_back({});
        lease_releases.emplace(scope, s->expr2);
        stmt(s->then_);
        emit_lease_release(s->expr2);
        if (opts.bpf) bpf_check_fault();
        lease_releases.erase(scope);
        defers.pop_back();
        transaction_locals.resize(local_mark);
        indent--;
        line("}");
        break;
      }
      case StmtKind::parallel_for: {
        emit_parallel_for(s);
        break;
      }
      case StmtKind::block: block_body(s); break;
      case StmtKind::expr:
        if (s->expr->kind == ExprKind::call && s->expr->builtin_print && check_binary) line("coax_nc_refuse(\"output\");");
        else if (s->expr->kind == ExprKind::call && s->expr->builtin_print) print(s->expr);
        else if (s->uninit) line("(void)(" + ex(s->expr) + ");");  // _ = e; (parser: a stmt_expr with its flag set)
        else line(ex(s->expr) + ";");
        if (opts.bpf) bpf_check_fault();
        break;
      case StmtKind::var: {
        transaction_locals.push_back({s->name,s->type,true,!s->uninit});
        std::string decl = c_type(s->type) + " " + local_name(s->name);
        // A large local is built in place, not copied from a temporary (#13735).
        if (s->expr ? in_place_lit(s->expr) : !s->uninit && in_place_type(s->type) && (opts.freestanding || needs_init(s->type) || type_has_struct_invariant(s->type))) {
          line(decl + ";");
          if (s->expr) build_in_place("&" + local_name(s->name), s->expr);
          else {
            line(clear_in_place(s->type, "&" + local_name(s->name)));
            if (!opts.bpf && type_has_struct_invariant(s->type))
              line("(void)coax_inv_" + tag(s->type) + "(" + local_name(s->name) + ");");
          }
          break;
        }
        if (s->expr) {
          std::string init_v = ex(s->expr);
          decl += " = " + init_v;
        } else if (!s->uninit) {
          std::string zv = zero_value(s->type);
          if (!opts.bpf && type_has_struct_invariant(s->type))
            zv = "coax_inv_" + tag(s->type) + "(" + zv + ")";
          decl += " = " + zv;
        }
        line(decl + ";");
        if (opts.bpf && s->expr) bpf_check_fault();
        break;
      }
      case StmtKind::assign:
        assign(s);
        break;
      case StmtKind::ret:
        if (opts.bpf) {
          if (s->expr) {
            std::string rv = ex(s->expr);
            line("coax_ret = " + rv + ";");
            ret_temp = true;
            bpf_check_fault();
          }
          if (any_defers_from(0)) emit_defers_from(0, "0");
          if (current) emit_ensures_contracts(current, s->expr ? "coax_ret" : "");
          line(s->expr ? "return coax_ret;" : "return;");
          break;
        }
        if (!any_defers_from(0) && !check_binary && !has_exit_checks(current)) {
          line(s->expr ? "return " + ex(s->expr) + ";" : "return;");
          break;
        }
        // The value first, then cleanup, #ensures, commit mark, then the return.
        if (s->expr) {
          std::string rv = ex(s->expr);
          line("coax_ret = " + rv + ";");
        }
        ret_temp = ret_temp || s->expr;
        if (any_defers_from(0)) emit_defers_from(0,s->expr?transaction_failure(current->ret,"coax_ret"):"0");
        if (current) {
          emit_ensures_contracts(current, s->expr ? "coax_ret" : "");
          emit_commit_mark(current, s->expr ? "coax_ret" : "");
        }
        if (opts.debug_info) out+=debug_line(file,s->loc);
        line(s->expr ? "return coax_ret;" : "return;");
        break;
      case StmtKind::break_:
      case StmtKind::continue_:
        emit_defers_from(loop_scopes.back());
        if (s->kind == StmtKind::continue_ && !loop_post_inv_stmts.empty() && loop_post_inv_stmts.back())
          emit_loop_invariants(loop_post_inv_stmts.back());
        line(s->kind == StmtKind::break_ ? "break;" : "continue;");
        break;
      case StmtKind::defer: break;  // registered by the enclosing block
      case StmtKind::assert_:  // checked in every build, like bounds and casts
        if (can_elide_assert(s)) {
          if (has_call(s->expr)) {
            std::string side = ex(s->expr);
            line("(void)(" + side + ");");
          }
          break;
        }
        if (opts.bpf) {
          std::string cond = condition(s->expr);
          bpf_check_fault();
          line("if (!" + cond + ") { *coax_bpf_fault = 1; goto coax_bpf_fail; }");
          bpf_fail_used = true;
          break;
        }
        line("if (!" + condition(s->expr) + ") coax_trap(\"assertion failed\", " + std::to_string(s->loc.line) + ");");
        break;
      case StmtKind::if_: {
        if (mutants) {
          // Sites inside a condition write statements before it, so an
          // `else if` gets its own block.
          std::string test = ex(s->expr);
          line("if (" + mutant_condition(s, test) + ")");
          stmt(s->then_);
          if (s->else_) { line("else {"); indent++; stmt(s->else_); indent--; line("}"); }
          break;
        }
        if (opts.bpf) {
          std::string cond_v = ex(s->expr);
          std::string cond_t = new_temp("_Bool");
          line(cond_t + " = (" + cond_v + ");");
          bpf_check_fault();
          line("if (" + cond_t + ")");
        } else {
          line("if " + condition(s->expr));
        }
        stmt(s->then_);
        if (s->else_) {
          line("else");
          stmt(s->else_);
        }
        break;
      }
      case StmtKind::switch_: {
        std::string value=capture(s->expr);
        if (opts.bpf) bpf_check_fault();
        if(is_sum(s->expr->type)) {
          line("if ("+value+".tag >= "+std::to_string(sum_count(s->expr->type))+") coax_trap(\"invalid sum tag\", "+std::to_string(s->loc.line)+");");
          if (opts.bpf) bpf_check_fault();
        }
        line("{");indent++;
        for(int32_t i=0;i<s->cases.count;i++){
          const SwitchCase *arm=s->cases[i];
          std::string tag=is_sum(s->expr->type)?value+".tag":value;
          std::string alternative=is_sum(s->expr->type) ? "UINT32_C("+std::to_string(arm->tag_value)+")" : int_text(s->expr->type,arm->tag_value);
          line(std::string(i?"else if (":"if (")+tag+" == "+alternative+") {");indent++;
          if(arm->binding)line("const "+c_type(arm->binding->type)+" "+local_name(arm->binding->name)+" = "+value+".payload."+sum_member((int32_t)arm->tag_value)+";");
          const size_t mark=transaction_locals.size();
          if(arm->binding)transaction_locals.push_back({arm->binding->name,arm->binding->type,false,true});
          stmt(arm->body);transaction_locals.resize(mark);indent--;line("}");
        }
        if(s->cases.count) {
          line("else coax_trap(\"invalid switch tag\", "+std::to_string(s->loc.line)+");");
          if (opts.bpf) bpf_check_fault();
        }
        indent--;line("}");break;
      }
      case StmtKind::while_:
        if (s->decreases.count > 0 && !can_elide_while_decreases(s)) {
          std::string has_t = new_temp("int");
          line(has_t + " = 0;");
          std::vector<std::string> prev_t((size_t)s->decreases.count);
          for (int32_t di = 0; di < s->decreases.count; ++di) {
            prev_t[(size_t)di] = new_temp(c_type(s->decreases[di]->type));
          }
          line("while (1) {");
          indent++;
          emit_loop_invariants(s);
          std::string test = ex(s->expr);
          if (mutants) line("if (!" + mutant_condition(s, "(" + test + ")") + ") break;");
          else line("if (!(" + test + ")) break;");
          const int32_t dline = s->decreases_loc.line ? s->decreases_loc.line : s->loc.line;
          std::vector<std::string> cur_t((size_t)s->decreases.count);
          for (int32_t di = 0; di < s->decreases.count; ++di) {
            const Expr *de = s->decreases[di];
            cur_t[(size_t)di] = new_temp(c_type(de->type));
            std::string dv = ex(de);
            line(cur_t[(size_t)di] + " = " + dv + ";");
            Type db = de->type && de->type->physical ? de->type->physical : de->type;
            if (db && db->is_signed) {
              if (opts.bpf) {
                line("if (" + cur_t[(size_t)di] + " < 0) { *coax_bpf_fault = 1; goto coax_bpf_fail; }");
                bpf_fail_used = true;
              } else {
                line("if (" + cur_t[(size_t)di] + " < 0) coax_trap(\"decreases measure negative\", " + std::to_string(de->loc.line ? de->loc.line : dline) + ");");
              }
            }
          }
          std::string lt_cond = build_lex_lt_cond(cur_t, prev_t);
          if (opts.bpf) {
            line("if (" + has_t + " && !(" + lt_cond + ")) { *coax_bpf_fault = 1; goto coax_bpf_fail; }");
            bpf_fail_used = true;
          } else {
            line("if (" + has_t + " && !(" + lt_cond + ")) coax_trap(\"decreases measure did not decrease\", " + std::to_string(dline) + ");");
          }
          for (int32_t di = 0; di < s->decreases.count; ++di) {
            line(prev_t[(size_t)di] + " = " + cur_t[(size_t)di] + ";");
          }
          line(has_t + " = 1;");
          loop(s->then_);
          indent--;
          line("}");
          break;
        }
        if (s->invariants.count > 0 && !can_elide_loop_invariants(s)) {
          line("while (1) {");
          indent++;
          emit_loop_invariants(s);
          std::string test = ex(s->expr);
          if (mutants) line("if (!" + mutant_condition(s, "(" + test + ")") + ") break;");
          else line("if (!(" + test + ")) break;");
          loop(s->then_);
          indent--;
          line("}");
          break;
        }
        if(mutants){
          line("while (1) {");indent++;
          std::string test=ex(s->expr);line("if (!"+mutant_condition(s,"("+test+")")+") break;");
          loop(s->then_);indent--;line("}");
        }else if(control(s->expr)){
          line("while (1) {");indent++;
          std::string test=ex(s->expr);line("if (!("+test+")) break;");
          loop(s->then_);indent--;line("}");
        }else{line("while " + condition(s->expr));loop(s->then_);}
        break;
      case StmtKind::for_range: {
        std::string t = c_type(s->type), n = std::to_string(temp_count++);
        std::string i = local_name(s->name);
        line("{");
        indent++;
        line(t + " coax_lo" + n + " = " + ex(s->expr) + ";");
        line(t + " coax_hi" + n + " = " + ex(s->expr2) + ";");
        std::string head = "for (" + t + " " + i + " = coax_lo" + n + "; " + i + " < coax_hi" + n + "; " + i + "++)";
        const size_t local_mark=transaction_locals.size();transaction_locals.push_back({s->name,s->type,true,true});
        if (s->invariants.count > 0 && !can_elide_loop_invariants(s)) {
          line("for (" + t + " " + i + " = coax_lo" + n + "; ; " + i + "++) {");
          indent++;
          emit_loop_invariants(s);
          line("if (!(" + i + " < coax_hi" + n + ")) break;");
          loop(s->then_);
          indent--;
          line("}");
        } else if (!versioned_for(s, n, head)) {
          line(head);
          loop(s->then_);
        }
        transaction_locals.resize(local_mark);
        indent--;
        line("}");
        break;
      }
      case StmtKind::for_each: {
        Type ct = s->expr->type;
        std::string n = std::to_string(temp_count++);
        std::string c = "coax_c" + n, i = "coax_i" + n, count, element;
        line("{");
        indent++;
        if (ct->kind == TypeKind::array) {
          // Iterate in place: writes by the body are seen by later iterations.
          if (is_place(s->expr)) line("const " + c_type(ct) + " *" + c + " = &(" + ex(s->expr) + ");");
          else {
            line(c_type(ct) + " " + c + "_value = " + ex(s->expr) + ";");
            line(c_type(ct) + " *" + c + " = &" + c + "_value;");
          }
          count = std::to_string(ct->length);
          element = c + "->e[" + i + "]";
        } else {
          line(c_type(ct) + " " + c + " = " + ex(s->expr) + ";");
          count = c + ".count";
          element = ct == &T_STRING ? "(uint8_t)" + c + ".data[" + i + "]" : c + ".data[" + i + "]";
        }
        const size_t local_mark=transaction_locals.size();transaction_locals.push_back({s->name,s->type,true,true});
        if(s->name2.count)transaction_locals.push_back({s->name2,T_INT,true,true});
        std::vector<std::string> prelude = {c_type(s->type) + " " + local_name(s->name) + " = " + element + ";"};
        if (s->name2.count) prelude.push_back("int64_t " + local_name(s->name2) + " = " + i + ";");
        if (s->invariants.count > 0 && !can_elide_loop_invariants(s)) {
          bool inv_uses_elem = false;
          for (const ContractClause &inv : s->invariants)
            if (expr_mentions_ident(inv.expr, s->name)) inv_uses_elem = true;
          if (!inv_uses_elem) {
            line("for (int64_t " + i + " = 0; ; " + i + "++) {");
            indent++;
            if (s->name2.count) line("int64_t " + local_name(s->name2) + " = " + i + ";");
            emit_loop_invariants(s);
            line("if (!(" + i + " < " + count + ")) break;");
            loop(s->then_, {c_type(s->type) + " " + local_name(s->name) + " = " + element + ";"});
            indent--;
            line("}");
          } else {
            line("for (int64_t " + i + " = 0; " + i + " < " + count + "; " + i + "++) {");
            indent++;
            for (const std::string &pl : prelude) line(pl);
            emit_loop_invariants(s);
            loop(s->then_, {}, s);
            emit_loop_invariants(s);
            indent--;
            line("}");
          }
        } else {
          line("for (int64_t " + i + " = 0; " + i + " < " + count + "; " + i + "++)");
          loop(s->then_, prelude);
        }
        transaction_locals.resize(local_mark);
        indent--;
        line("}");
        break;
      }
    }
  }

  // ---- loop versioning ----
  // A for loop L, outside any other versioned loop, in an optimized C
  // product (native optimization 1 or more, as --release selects; not a
  // device, Metal or verification build). -O0 output has no versioned loops. Its candidate indexes are v[x]
  // where v is a local array (its length is its type's, wherever it is
  // declared) or a view named by an identifier L never declares or assigns,
  // and x is affine: integer literals and constants, identifiers L
  // never declares or assigns, `.count` of such a view, L's counter, and the
  // counters of for loops inside L (declared once, with affine bounds, used
  // only inside their own loop), combined with + - * and / by a positive
  // integer literal. The guard evaluates
  // every subexpression's interval with exact endpoints (IV_RUNTIME); the
  // fast copy runs only when all of them fit in int64 and every candidate
  // index is inside its view or array.
  struct VScan {
    const Stmt *loop = nullptr;
    std::map<std::string, int> declared;
    std::set<std::string> assigned;
    std::map<std::string, const Stmt *> counters;              // nested for loops, by counter name
    std::map<const Stmt *, std::vector<const Stmt *>> outer;  // a nested for loop: the nested for loops around it
    std::vector<std::pair<const Expr *, std::vector<const Stmt *>>> indexes;  // with the nested for loops around each
    std::vector<std::pair<const Expr *, std::vector<const Stmt *>>> vec4_loads;
    std::vector<const Stmt *> stack;
  };
  static std::string name_of(Str n) { return std::string(n.data, (size_t)n.count); }
  void vscan_expr(const Expr *e, VScan &v) {
    if (!e) return;
    if (e->kind == ExprKind::index) v.indexes.push_back({e, v.stack});
    if (e->kind == ExprKind::call && is_vec4_load_primitive(e->proc) && e->args.count == 3) v.vec4_loads.push_back({e, v.stack});
    vscan_expr(e->lhs, v); vscan_expr(e->rhs, v); vscan_expr(e->third, v);
    for (int32_t k = 0; k < e->args.count; k++) vscan_expr(e->args[k], v);
    for (int32_t k = 0; k < e->fields.count; k++) vscan_expr(e->fields[k].value, v);
  }
  void vscan_stmt(const Stmt *s, VScan &v) {
    if (!s) return;
    switch (s->kind) {
      case StmtKind::block: for (int32_t k = 0; k < s->body.count; k++) vscan_stmt(s->body[k], v); break;
      case StmtKind::var: v.declared[name_of(s->name)]++; vscan_expr(s->expr, v); break;
      case StmtKind::assign:
        if (s->target && s->target->kind == ExprKind::ident) v.assigned.insert(name_of(s->target->text));
        vscan_expr(s->target, v); vscan_expr(s->expr, v); break;
      case StmtKind::for_range:
        v.declared[name_of(s->name)]++;
        v.counters[name_of(s->name)] = s;
        v.outer[s] = v.stack;
        vscan_expr(s->expr, v); vscan_expr(s->expr2, v);
        v.stack.push_back(s); vscan_stmt(s->then_, v); v.stack.pop_back();
        break;
      case StmtKind::for_each:
        v.declared[name_of(s->name)]++;
        if (s->name2.count) v.declared[name_of(s->name2)]++;
        vscan_expr(s->expr, v); vscan_stmt(s->then_, v); break;
      case StmtKind::switch_:
        vscan_expr(s->expr, v);
        for (const SwitchCase *arm : s->cases) {
          if (arm->binding) v.declared[name_of(arm->binding->name)]++;
          vscan_stmt(arm->body, v);
        }
        break;
      default:
        vscan_expr(s->expr, v); vscan_expr(s->expr2, v); vscan_expr(s->target, v);
        vscan_stmt(s->then_, v); vscan_stmt(s->else_, v); break;
    }
  }
  bool invariant(const std::string &n, const VScan &v) const {
    return !v.declared.count(n) && !v.assigned.count(n) && n != name_of(v.loop->name);
  }
  // A nested counter usable where the nested for loops `around` enclose the use.
  const Stmt *counter(const std::string &n, const VScan &v, const std::vector<const Stmt *> &around) const {
    auto c = v.counters.find(n);
    if (c == v.counters.end() || v.declared.at(n) != 1 || v.assigned.count(n) || c->second->type != T_INT) return nullptr;
    if (std::find(around.begin(), around.end(), c->second) == around.end()) return nullptr;
    return c->second;
  }
  bool affine(const Expr *e, const VScan &v, const std::vector<const Stmt *> &around, int depth = 0) const {
    if (!e || e->type != T_INT || depth > 64) return false;
    switch (e->kind) {
      case ExprKind::int_lit: return true;
      case ExprKind::ident: {
        if (e->constant) return e->constant->expr && e->constant->expr->kind == ExprKind::int_lit;
        std::string n = name_of(e->text);
        if (n == name_of(v.loop->name)) return v.loop->type == T_INT && !v.declared.count(n) && !v.assigned.count(n);
        if (const Stmt *c = counter(n, v, around)) {
          const std::vector<const Stmt *> &o = v.outer.at(c);
          return affine(c->expr, v, o, depth + 1) && affine(c->expr2, v, o, depth + 1);
        }
        return invariant(n, v);
      }
      case ExprKind::binary:
        if (e->op == Tok::slash)
          return e->rhs->kind == ExprKind::int_lit && (int64_t)e->rhs->int_value > 0 && affine(e->lhs, v, around, depth + 1);
        return (e->op == Tok::plus || e->op == Tok::minus || e->op == Tok::star) && affine(e->lhs, v, around, depth + 1) &&
               affine(e->rhs, v, around, depth + 1);
      case ExprKind::field:
        return e->field_index == -2 && e->lhs->kind == ExprKind::ident && !e->lhs->constant &&
               e->lhs->type->kind == TypeKind::view && invariant(name_of(e->lhs->text), v);
      default: return false;
    }
  }
  // The guard's interval for e, as a coax_iv temporary; ok is the guard flag.
  std::string interval(const Expr *e, const VScan &v, const std::vector<const Stmt *> &around, const std::string &ok,
                       const std::string &lo, const std::string &hi, std::map<const Stmt *, std::string> &done) {
    std::string t = "coax_iv" + std::to_string(temp_count++);
    switch (e->kind) {
      case ExprKind::int_lit: case ExprKind::field: {
        std::string x = ex(e);
        line("coax_iv " + t + " = {(int64_t)(" + x + "), (int64_t)(" + x + ")};");
        return t;
      }
      case ExprKind::ident: {
        std::string n = name_of(e->text);
        if (!e->constant && n == name_of(v.loop->name)) {
          line("coax_iv " + t + " = {(int64_t)(" + lo + "), (int64_t)(" + lo + ")};");
          line(ok + " = " + ok + " && " + lo + " < " + hi + ";");
          line("if (" + ok + ") " + t + ".hi = (int64_t)(" + hi + ") - 1;");
          return t;
        }
        if (const Stmt *c = e->constant ? nullptr : counter(n, v, around)) {
          auto d = done.find(c);
          if (d != done.end()) return d->second;
          const std::vector<const Stmt *> &o = v.outer.at(c);
          std::string a = interval(c->expr, v, o, ok, lo, hi, done), b = interval(c->expr2, v, o, ok, lo, hi, done);
          line("coax_iv " + t + " = {" + a + ".lo, " + a + ".lo};");
          line(ok + " = " + ok + " && " + a + ".lo < " + b + ".hi;");
          line("if (" + ok + ") " + t + ".hi = " + b + ".hi - 1;");
          done[c] = t;
          return t;
        }
        std::string x = ex(e);
        line("coax_iv " + t + " = {(int64_t)(" + x + "), (int64_t)(" + x + ")};");
        return t;
      }
      default: {
        std::string a = interval(e->lhs, v, around, ok, lo, hi, done), b = interval(e->rhs, v, around, ok, lo, hi, done);
        // Division by a positive literal truncates toward zero, which keeps the order.
        if (e->op == Tok::slash) {
          line("coax_iv " + t + " = {" + a + ".lo / " + b + ".lo, " + a + ".hi / " + b + ".lo};");
          return t;
        }
        const char *f = e->op == Tok::plus ? "coax_iv_add" : e->op == Tok::minus ? "coax_iv_sub" : "coax_iv_mul";
        line("coax_iv " + t + " = {0, 0};");
        line(ok + " = " + ok + " && " + f + "(" + a + ", " + b + ", &" + t + ");");
        return t;
      }
    }
  }
  // An affine index in plain C: the guard has shown no step overflows.
  std::string plain_index_inner(const Expr *e, const char *cast_t) {
    if (e->kind == ExprKind::binary) {
      std::string a = plain_index_inner(e->lhs, cast_t);
      std::string b = plain_index_inner(e->rhs, cast_t);
      return "(" + a + (e->op == Tok::plus ? " + " : e->op == Tok::minus ? " - " : e->op == Tok::slash ? " / " : " * ") + b + ")";
    }
    return std::string(cast_t) + "(" + ex(e) + ")";
  }
  std::string plain_index(const Expr *e) {
    return plain_index_inner(e, "(int64_t)");
  }
  bool versioned_for(const Stmt *s, const std::string &n, const std::string &head) {
    if (opts.optimization < 1 || opts.metal || verification || version_depth > 0 || s->type != T_INT) return false;
    VScan v;
    v.loop = s;
    vscan_stmt(s->then_, v);
    const bool want_note = opts.notes && !check_binary && file && file->src;
    const std::string vproc = current ? to_std(current->name) : "";
    bool has_candidate = false;
    std::string miss_reason;
    if (v.declared.count(name_of(s->name))) {
      if (want_note && (!v.indexes.empty() || !v.vec4_loads.empty())) {
        emit_opt_note(file->src, s->loc, "N0201", "versioned-for", vproc,
                      "for-loop counter '" + to_std(s->name) + "' is redeclared inside loop; keeping per-iteration bounds checks");
      }
      return false;  // L's counter shadowed inside L
    }
    std::vector<std::pair<const Expr *, std::vector<const Stmt *>>> picked, picked_vec4;
    for (auto &x : v.indexes) {
      const Expr *e = x.first;
      Type lt = e->lhs->type;
      if (lt == &T_STRING || (lt->kind != TypeKind::view && lt->kind != TypeKind::array)) continue;
      has_candidate = true;
      if (e->lhs->kind != ExprKind::ident || e->lhs->constant) {
        if (miss_reason.empty()) miss_reason = "indexed base expression is not a local or parameter identifier; keeping per-iteration bounds checks";
        continue;
      }
      if (lt->kind == TypeKind::view && !invariant(name_of(e->lhs->text), v)) {
        if (miss_reason.empty())
          miss_reason = "slice '" + to_std(e->lhs->text) + "' is not loop-invariant (mutated, reassigned, or body calls a procedure); keeping per-iteration bounds checks";
        continue;
      }
      if (!affine(e->rhs, v, x.second)) {
        if (miss_reason.empty())
          miss_reason = "index into '" + to_std(e->lhs->text) + "' is not affine in loop counter '" + to_std(s->name) + "'; keeping per-iteration bounds checks";
        continue;
      }
      picked.push_back(x);
    }
    if (picked.empty() && picked_vec4.empty()) {
      if (want_note && has_candidate && !miss_reason.empty())
        emit_opt_note(file->src, s->loc, "N0201", "versioned-for", vproc, miss_reason);
      return false;
    }
    // If the loop bounds are constant non-negative literals and every picked
    // index is a fixed array indexed directly by this loop's counter within
    // the array's length, bounds hold statically: emit the single unchecked
    // loop directly without duplicating the body or emitting coax_iv guards.
    auto const_lit = [](const Expr *x) -> const Expr * {
      if (x && x->kind == ExprKind::ident && x->constant && x->constant->expr) x = x->constant->expr;
      return x && x->kind == ExprKind::int_lit ? x : nullptr;
    };
    const Expr *lo_lit = const_lit(s->expr), *hi_lit = const_lit(s->expr2);
    if (picked_vec4.empty() && lo_lit && hi_lit && (int64_t)lo_lit->int_value >= 0) {
      const int64_t hi_v = (int64_t)hi_lit->int_value;
      const std::string cname = name_of(s->name);
      bool all_static = true;
      for (auto &x : picked) {
        const Expr *e = x.first;
        if (e->lhs->type->kind != TypeKind::array || hi_v > e->lhs->type->length ||
            e->rhs->kind != ExprKind::ident || e->rhs->constant || name_of(e->rhs->text) != cname) {
          all_static = false;
          break;
        }
      }
      if (all_static) {
        version_depth++;
        for (auto &x : picked) unchecked.insert(x.first);
        line(head);
        loop(s->then_);
        unchecked.clear();
        version_depth--;
        return true;
      }
    }
    std::string ok = "coax_ok" + n, lo = "coax_lo" + n, hi = "coax_hi" + n;
    line("int " + ok + " = 1;");
    std::map<const Stmt *, std::string> done;
    for (auto &x : picked) {
      const Expr *e = x.first;
      std::string iv = interval(e->rhs, v, x.second, ok, lo, hi, done);
      std::string count = e->lhs->type->kind == TypeKind::view ? "(" + ex(e->lhs) + ").count" : "INT64_C(" + std::to_string(e->lhs->type->length) + ")";
      line(ok + " = " + ok + " && " + iv + ".lo >= 0 && " + iv + ".hi < " + count + ";");
    }
    for (auto &x : picked_vec4) {
      const Expr *e = x.first;
      std::string iv = interval(e->args[1], v, x.second, ok, lo, hi, done);
      std::string src_e = ex(e->args[0]);
      std::string extra;
      if (!(e->args[2]->kind == ExprKind::slice && !e->args[2]->rhs && e->args[2]->lhs->type->kind == TypeKind::array)) {
        std::string dst_e = ex(e->args[2]);
        extra = " && (" + dst_e + ").count >= 4";
      }
      line(ok + " = " + ok + " && " + iv + ".lo >= 0 && " + iv + ".hi < ((" + src_e + ").count >> 2)" + extra + ";");
    }
    versioned = true;
    version_depth++;
    line("if (" + ok + ")");
    line("{");
    indent++;
    for (auto &x : picked) unchecked.insert(x.first);
    for (auto &x : picked_vec4) unchecked.insert(x.first);
    line(head);
    loop(s->then_);
    unchecked.clear();
    indent--;
    line("}");
    line("else");
    line("{");
    indent++;
    line(head);
    loop(s->then_);
    indent--;
    line("}");
    version_depth--;
    return true;
  }

  void loop(const Stmt *body, const std::vector<std::string> &prelude = {}, const Stmt *post_inv_stmt = nullptr) {
    loop_scopes.push_back(defers.size());
    loop_post_inv_stmts.push_back(post_inv_stmt);
    if (mutants) {
      // One tick an iteration: a mutant's work is limited as the evaluator's steps limit it.
      std::vector<std::string> counted = prelude;
      counted.push_back("COAX_NM_TICK();");
      block_body(body, counted);
    } else block_body(body, prelude);
    loop_post_inv_stmts.pop_back();
    loop_scopes.pop_back();
  }

  // ---- declarations ----

  std::string bpf_helper_decl(const ProcDecl *p) {
    std::string params;
    if (p->params.count == 0) params = "void";
    for (int32_t i = 0; i < p->params.count; i++) {
      if (i) params += ", ";
      params += c_type(p->params[i].type);
    }
    std::string ret = c_type(p->ret);
    if (p->bpf_helper_has_id) {
      return "static " + ret + " (* const " + to_std(p->name) + ")(" + params + ") = (" + ret + " (*)(" + params + "))" + std::to_string(p->bpf_helper_id);
    }
    return "extern " + ret + " " + to_std(p->name) + "(" + params + ")";
  }

  std::string prototype(const ProcDecl *p, bool header = false, bool allow_ref = true) {
    if (opts.bpf && p->foreign && p->bpf_helper) return bpf_helper_decl(p);
    // #inline, where this unit holds the one definition: not a device kernel's helper, a header or a --split unit.
    const bool inline_here = p->inline_c && !header && !split && !opts.bpf;
    inlined = inlined || inline_here;
    const uint64_t rmask = (!header && allow_ref) ? by_ref_mask(p) : 0;
    const bool bpf_internal = opts.bpf && !p->foreign && !p->export_c && p->bpf_sec.count == 0;
    const bool exported = p->export_c || p->bpf_sec.count != 0;
    std::string sec_prefix = (opts.bpf && !header && p->bpf_sec.count != 0) ? "SEC(\"" + escape_path(to_std(p->bpf_sec)) + "\") " : "";
    std::string s = sec_prefix + (bpf_internal ? "COAX_BPF_INLINE " : header || (exported && !verification) ? "" : p->foreign && !check_binary ? "extern " : split ? "" : inline_here ? "COAX_INLINE " : "static ") + c_type(p->ret) + " " +
                    (rmask ? ref_proc_name(p) : proc_name(p)) + "(";
    if (p->params.count == 0 && !bpf_internal) s += "void";
    for (int32_t i = 0; i < p->params.count; i++) {
      if (i) s += ", ";
      if (i < 64 && ((rmask >> i) & 1u)) {
        s += "const " + c_type(p->params[i].type) + " * const " + local_name(p->params[i].name);
      } else {
        s += c_type(p->params[i].type);
        if (!header) s += " " + local_name(p->params[i].name);
        else if (!is_c_keyword(p->params[i].name)) s += " " + to_std(p->params[i].name);
      }
    }
    if (bpf_internal) s += std::string(p->params.count ? ", " : "") + "int *coax_bpf_fault";
    return s + ")";
  }

  static std::string build_lex_lt_cond(const std::vector<std::string> &cur, const std::vector<std::string> &prev) {
    if (cur.empty()) return "0";
    std::string cond;
    std::string eq_prefix;
    for (size_t i = 0; i < cur.size(); ++i) {
      std::string term = "(" + cur[i] + " < " + prev[i] + ")";
      if (!eq_prefix.empty()) term = "(" + eq_prefix + " && " + term + ")";
      if (cond.empty()) cond = term;
      else cond += " || " + term;
      std::string eq = "(" + cur[i] + " == " + prev[i] + ")";
      if (eq_prefix.empty()) eq_prefix = eq;
      else eq_prefix += " && " + eq;
    }
    return cond;
  }

  bool is_same_scc(const ProcDecl *a, const ProcDecl *b) const {
    if (!a || !b) return false;
    if (a == b) return true;
    if (!file || !file->trap_elide) return false;
    auto ia = file->trap_elide->scc_rep.find(a);
    auto ib = file->trap_elide->scc_rep.find(b);
    return ia != file->trap_elide->scc_rep.end() && ib != file->trap_elide->scc_rep.end() && ia->second == ib->second;
  }

  bool needs_decreases_helper(const ProcDecl *p) const {
    return p && !p->foreign && p->decreases.count > 0 && !opts.bpf;
  }

  std::string decreases_check_name(const ProcDecl *p) {
    return "coax_dc_" + proc_name(p);
  }

  std::string decreases_check_prototype(const ProcDecl *p) {
    std::string s = std::string(split ? "" : "static ") + "void " + decreases_check_name(p) + "(";
    bool comma = false;
    for (int32_t i = 0; i < p->params.count; i++) {
      if (comma) s += ", ";
      s += c_type(p->params[i].type) + " " + local_name(p->params[i].name);
      comma = true;
    }
    for (int32_t di = 0; di < p->decreases.count; di++) {
      if (comma) s += ", ";
      s += c_type(p->decreases[di]->type) + " coax_dc_prev_" + std::to_string(di);
      comma = true;
    }
    if (comma) s += ", ";
    s += "int32_t coax_dc_line)";
    return s;
  }

  std::string decreases_check_function(const ProcDecl *p) {
    if (!needs_decreases_helper(p)) return "";
    const ProcDecl *prev_cur = current;
    const uint64_t prev_rmask = current_ref_mask;
    const bool prev_sup = suppress_by_ref;
    current = p;
    current_ref_mask = 0;
    suppress_by_ref = true;
    mapping_active = false;
    out.clear();
    temps.clear();
    lowered.clear();
    pf_helper_fns.clear();
    indent = 1;
    std::vector<std::string> cur_v((size_t)p->decreases.count), prev_v((size_t)p->decreases.count);
    for (int32_t di = 0; di < p->decreases.count; ++di) {
      const Expr *de = p->decreases[di];
      std::string cn = "coax_dc_cur_" + std::to_string(di);
      temps.push_back(c_type(de->type) + " " + cn + ";");
      std::string dv = ex(de);
      line(cn + " = " + dv + ";");
      Type db = de->type && de->type->physical ? de->type->physical : de->type;
      if (db && db->is_signed) {
        line("if (" + cn + " < 0) coax_trap(\"decreases measure negative\", coax_dc_line);");
      }
      cur_v[(size_t)di] = cn;
      prev_v[(size_t)di] = "coax_dc_prev_" + std::to_string(di);
    }
    line("if (!(" + build_lex_lt_cond(cur_v, prev_v) + ")) coax_trap(\"decreases measure did not decrease\", coax_dc_line);");
    std::string fn = "\n" + decreases_check_prototype(p) + " {\n";
    for (const std::string &t : temps) fn += "  " + t + "\n";
    fn += out + "}\n";
    out.clear();
    temps.clear();
    lowered.clear();
    pf_helper_fns.clear();
    suppress_by_ref = prev_sup;
    current_ref_mask = prev_rmask;
    current = prev_cur;
    return fn;
  }

  bool has_exit_checks(const ProcDecl *p) const {
    if (!p) return false;
    for (const ContractClause &c : p->contracts) if (c.ensures) return true;
    if (!p->foreign && !opts.bpf) {
      if (p->ret != &T_VOID && type_has_struct_invariant(p->ret)) return true;
      for (int32_t i = 0; i < p->params.count; ++i)
        if (proc_checks_view_param_invariants(p, i)) return true;
    }
    return false;
  }

  static bool ref_of_scalar_elem(Type t) {
    return t && (t->kind == TypeKind::integer || t->kind == TypeKind::floating || t->kind == TypeKind::bool_ || t->kind == TypeKind::enum_);
  }
  static bool ref_of_wrapper_supported(const ProcDecl *p) {
    if (!p || p->foreign || !p->ref_of || !p->ref_of->target) return false;
    if (p->ret != &T_VOID && !ref_of_scalar_elem(p->ret)) return false;
    for (const Param &prm : p->params) {
      if (prm.type && prm.type->kind == TypeKind::view && !ref_of_scalar_elem(prm.type->elem)) return false;
    }
    return true;
  }
  std::string ref_of_verify_name(const ProcDecl *p) {
    return "coax_rv_" + proc_name(p);
  }
  std::string ref_of_verify_prototype(const ProcDecl *p) {
    std::string s = std::string(split ? "" : "static ") + c_type(p->ret) + " " + ref_of_verify_name(p) + "(";
    for (int32_t i = 0; i < p->params.count; i++) {
      if (i) s += ", ";
      s += c_type(p->params[i].type) + " " + local_name(p->params[i].name);
    }
    if (p->params.count) s += ", ";
    s += "int32_t coax_rv_line)";
    return s;
  }
  static std::string ref_of_c_double(double v) {
    char buf[64];
    snprintf(buf, sizeof buf, "%.17g", v);
    std::string s = buf;
    if (s.find('.') == std::string::npos && s.find('e') == std::string::npos && s.find('E') == std::string::npos) s += ".0";
    return s;
  }
  static std::string ref_of_c_tol_desc(const RefOfSpec *spec) {
    if (!spec || (!spec->has_ulp && !spec->has_abs_tol && !spec->has_rel_tol)) return "ulp = 0 (bit-exact)";
    std::string s;
    char buf[64];
    if (spec->has_ulp) s += "ulp = " + std::to_string(spec->ulp);
    if (spec->has_abs_tol) {
      if (!s.empty()) s += ", ";
      snprintf(buf, sizeof buf, "abs_tol = %.9g", spec->abs_tol);
      s += buf;
    }
    if (spec->has_rel_tol) {
      if (!s.empty()) s += ", ";
      snprintf(buf, sizeof buf, "rel_tol = %.9g", spec->rel_tol);
      s += buf;
    }
    return s;
  }
  std::string emit_ref_of_scalar_cmp(Type t, const std::string &a, const std::string &b, const ProcDecl *p,
                                     const std::string &where_cstr, const std::string &idx_expr, const std::string &cleanup) {
    const RefOfSpec *spec = p->ref_of;
    const std::string pc = c_string_text(p->name);
    const std::string rc = c_string_text(spec->target->name);
    const std::string tc = "\"" + escape_path(ref_of_c_tol_desc(spec)) + "\"";
    if (t->kind == TypeKind::floating) {
      const std::string ulp_fn = t->bits == 32 ? "coax_rv_ulp_f32((float)(" + a + "), (float)(" + b + "))"
                                               : "coax_rv_ulp_f64((double)(" + a + "), (double)(" + b + "))";
      const std::string has_ulp = spec->has_ulp ? "1" : "0";
      const std::string ulp_val = "UINT64_C(" + std::to_string(spec->ulp) + ")";
      const std::string has_abs = spec->has_abs_tol ? "1" : "0";
      const std::string abs_val = ref_of_c_double(spec->abs_tol);
      const std::string has_rel = spec->has_rel_tol ? "1" : "0";
      const std::string rel_val = ref_of_c_double(spec->rel_tol);
      return "{ uint64_t coax_rv_u = " + ulp_fn + "; if (!coax_rv_fp_ok((double)(" + a + "), (double)(" + b + "), coax_rv_u, " +
             has_ulp + ", " + ulp_val + ", " + has_abs + ", " + abs_val + ", " + has_rel + ", " + rel_val + ")) { " +
             cleanup + "coax_rv_fail_fp(" + pc + ", " + rc + ", " + where_cstr + ", " + idx_expr + ", (double)(" + a +
             "), (double)(" + b + "), coax_rv_u, " + tc + ", coax_rv_line); } }";
    }
    if (t->kind == TypeKind::bool_) {
      return "if ((_Bool)(" + a + ") != (_Bool)(" + b + ")) { " + cleanup + "coax_rv_fail_bool(" + pc + ", " + rc + ", " +
             where_cstr + ", " + idx_expr + ", (_Bool)(" + a + "), (_Bool)(" + b + "), coax_rv_line); }";
    }
    const bool is_signed = t->kind == TypeKind::enum_ ? t->elem->is_signed : t->is_signed;
    if (is_signed) {
      return "if ((int64_t)(" + a + ") != (int64_t)(" + b + ")) { " + cleanup + "coax_rv_fail_i64(" + pc + ", " + rc + ", " +
             where_cstr + ", " + idx_expr + ", (int64_t)(" + a + "), (int64_t)(" + b + "), coax_rv_line); }";
    }
    return "if ((uint64_t)(" + a + ") != (uint64_t)(" + b + ")) { " + cleanup + "coax_rv_fail_u64(" + pc + ", " + rc + ", " +
           where_cstr + ", " + idx_expr + ", (uint64_t)(" + a + "), (uint64_t)(" + b + "), coax_rv_line); }";
  }
  std::string emit_ref_of_wrapper(const ProcDecl *p) {
    if (!verification || !ref_of_wrapper_supported(p)) return "";
    ref_of_verify = true;
    const ProcDecl *target = p->ref_of->target;
    const uint64_t pm = by_ref_mask(p);
    const uint64_t tm = by_ref_mask(target);
    std::string s = "\n" + ref_of_verify_prototype(p) + " {\n";
    std::string cleanup;
    for (int32_t i = 0; i < p->params.count; i++) {
      const Param &prm = p->params[i];
      if (!prm.type || prm.type->kind != TypeKind::view) continue;
      const std::string vn = local_name(prm.name);
      const std::string vt = c_type(prm.type);
      const std::string et = c_type(prm.type->elem);
      const std::string an = "coax_rv_arg_" + std::to_string(i);
      const std::string mn = "coax_rv_mem_" + std::to_string(i);
      cleanup += "free(" + mn + "); ";
      s += "  void *" + mn + " = NULL;\n";
      s += "  " + vt + " " + an + " = {0, 0};\n";
      std::string alias_cond;
      for (int32_t j = 0; j < i; j++) {
        if (p->params[j].type == prm.type) {
          const std::string pv = local_name(p->params[j].name);
          const std::string pa = "coax_rv_arg_" + std::to_string(j);
          s += "  " + std::string(alias_cond.empty() ? "if" : "else if") + " (" + vn + ".data == " + pv + ".data && " +
               vn + ".count == " + pv + ".count) { " + an + " = " + pa + "; }\n";
          alias_cond = "else ";
        }
      }
      s += "  " + alias_cond + "if (" + vn + ".count > 0) {\n";
      s += "    " + mn + " = malloc((size_t)" + vn + ".count * sizeof(" + et + "));\n";
      s += "    if (!" + mn + ") abort();\n";
      s += "    memcpy(" + mn + ", " + vn + ".data, (size_t)" + vn + ".count * sizeof(" + et + "));\n";
      s += "    " + an + " = (" + vt + "){(" + et + " *)" + mn + ", " + vn + ".count};\n";
      s += "  }\n";
    }
    std::string pcall = (pm ? ref_proc_name(p) : proc_name(p)) + "(";
    for (int32_t i = 0; i < p->params.count; i++) {
      if (i) pcall += ", ";
      const std::string vn = local_name(p->params[i].name);
      pcall += (i < 64 && ((pm >> i) & 1u)) ? ("&" + vn) : vn;
    }
    pcall += ")";
    std::string tcall = (tm ? ref_proc_name(target) : proc_name(target)) + "(";
    for (int32_t i = 0; i < p->params.count; i++) {
      if (i) tcall += ", ";
      const bool is_v = p->params[i].type && p->params[i].type->kind == TypeKind::view;
      const std::string vn = is_v ? ("coax_rv_arg_" + std::to_string(i)) : local_name(p->params[i].name);
      tcall += (i < 64 && ((tm >> i) & 1u)) ? ("&" + vn) : vn;
    }
    tcall += ")";
    if (p->ret != &T_VOID) {
      s += "  " + c_type(p->ret) + " coax_rv_actual = " + pcall + ";\n";
      s += "  " + c_type(p->ret) + " coax_rv_expected = " + tcall + ";\n";
    } else {
      s += "  " + pcall + ";\n";
      s += "  " + tcall + ";\n";
    }
    for (int32_t i = 0; i < p->params.count; i++) {
      const Param &prm = p->params[i];
      if (!prm.type || prm.type->kind != TypeKind::view) continue;
      const std::string vn = local_name(prm.name);
      const std::string an = "coax_rv_arg_" + std::to_string(i);
      const std::string w = c_string_text(prm.name);
      s += "  for (int64_t coax_rv_i = 0; coax_rv_i < " + vn + ".count; coax_rv_i++) {\n";
      s += "    " + emit_ref_of_scalar_cmp(prm.type->elem, vn + ".data[coax_rv_i]", an + ".data[coax_rv_i]", p, w, "coax_rv_i", cleanup) + "\n";
      s += "  }\n";
    }
    if (p->ret != &T_VOID) {
      s += "  " + emit_ref_of_scalar_cmp(p->ret, "coax_rv_actual", "coax_rv_expected", p, "\"return\"", "-1", cleanup) + "\n";
    }
    if (!cleanup.empty()) s += "  " + cleanup + "\n";
    if (p->ret != &T_VOID) s += "  return coax_rv_actual;\n";
    s += "}\n";
    return s;
  }

  std::string foreign_contract_name(const ProcDecl *p) {
    return "coax_fcontract_" + proc_name(p);
  }

  std::string foreign_contract_prototype(const ProcDecl *p) {
    std::string s = std::string(split ? "" : "static ") + c_type(p->ret) + " " + foreign_contract_name(p) + "(";
    if (p->params.count == 0) s += "void";
    for (int32_t i = 0; i < p->params.count; i++) {
      if (i) s += ", ";
      s += c_type(p->params[i].type) + " " + local_name(p->params[i].name);
    }
    return s + ")";
  }

  void emit_contract_trap(const ProcDecl *p, const ContractClause &c) {
    std::string cond = condition(c.expr);
    const std::string what = std::string(c.ensures ? "#ensures" : "#requires") + " contract failed in '" + escape_path(to_std(p->name)) + "'";
    if (opts.bpf) {
      bpf_check_fault();
      line("if (!" + cond + ") { *coax_bpf_fault = 1; goto coax_bpf_fail; }");
      bpf_fail_used = true;
      return;
    }
    line("if (!" + cond + ") coax_trap(\"" + what + "\", " + std::to_string(c.loc.line) + ");");
  }

  void emit_entry_contracts(const ProcDecl *p) {
    if (!p) return;
    if (!opts.bpf && p->export_c && !p->foreign) {
      for (int32_t pi = 0; pi < p->params.count; ++pi) {
        Type pt = p->params[pi].type;
        std::string vn = is_current_ref_param(p->params[pi].name) ? "(*" + local_name(p->params[pi].name) + ")" : local_name(p->params[pi].name);
        if (pt && pt->kind == TypeKind::view && type_has_struct_invariant(pt->elem)) {
          line("for (int64_t coax_ei = 0; coax_ei < " + vn + ".count; coax_ei++) (void)coax_inv_" + tag(pt->elem) + "(" + vn + ".data[coax_ei]);");
        } else if (type_has_struct_invariant(pt)) {
          line("(void)coax_inv_" + tag(pt) + "(" + vn + ");");
        }
      }
    }
    if (p->contracts.count == 0 && p->decreases.count == 0) return;
    for (const ContractClause &c : p->contracts) {
      if (c.ensures) continue;
      debug_location = c.loc;
      emit_contract_trap(p, c);
    }
    if (!p->foreign && p->decreases.count > 0) {
      const bool elide_entry_dec = !mutants && (p->no_traps || p->total);
      for (int32_t di = 0; di < p->decreases.count; ++di) {
        const Expr *de = p->decreases[di];
        std::string slot = "coax_pdec_" + std::to_string(di);
        temps.push_back(c_type(de->type) + " " + slot + ";");
        debug_location = de->loc;
        std::string dv = ex(de);
        line(slot + " = " + dv + ";");
        if (opts.bpf) bpf_check_fault();
        Type db = de->type && de->type->physical ? de->type->physical : de->type;
        if (!elide_entry_dec && db && db->is_signed) {
          if (opts.bpf) {
            line("if (" + slot + " < 0) { *coax_bpf_fault = 1; goto coax_bpf_fail; }");
            bpf_fail_used = true;
          } else {
            line("if (" + slot + " < 0) coax_trap(\"decreases measure negative\", " + std::to_string(de->loc.line ? de->loc.line : p->decreases_loc.line) + ");");
          }
        }
      }
    }
    if (p->old_count > 0) {
      std::function<void(const Expr *)> capture_old = [&](const Expr *node) {
        if (!node) return;
        if (node->kind == ExprKind::old_) {
          const std::string slot = "coax_old_" + std::to_string(node->old_index);
          temps.push_back(c_type(node->type) + " " + slot + ";");
          debug_location = node->loc;
          std::string val = ex(node->lhs);
          line(slot + " = " + val + ";");
          if (opts.bpf) bpf_check_fault();
          return;
        }
        capture_old(node->lhs);
        capture_old(node->rhs);
        capture_old(node->third);
        for (const Expr *a : node->args) capture_old(a);
        for (const FieldInit &f : node->fields) capture_old(f.value);
      };
      for (const ContractClause &c : p->contracts) {
        if (c.ensures) capture_old(c.expr);
      }
    }
  }

  void emit_ensures_contracts(const ProcDecl *p, const std::string &res_expr) {
    if (!has_exit_checks(p)) return;
    const std::string prev_res = ensures_result_expr;
    ensures_result_expr = res_expr;
    for (const ContractClause &c : p->contracts) {
      if (!c.ensures) continue;
      debug_location = c.loc;
      emit_contract_trap(p, c);
    }
    ensures_result_expr = prev_res;
    if (!opts.bpf && !p->foreign) {
      if (!res_expr.empty() && p->ret != &T_VOID && type_has_struct_invariant(p->ret)) {
        line("(void)coax_inv_" + tag(p->ret) + "(" + res_expr + ");");
      }
      for (int32_t pi = 0; pi < p->params.count; ++pi) {
        if (!proc_checks_view_param_invariants(p, pi)) continue;
        std::string vn = is_current_ref_param(p->params[pi].name) ? "(*" + local_name(p->params[pi].name) + ")" : local_name(p->params[pi].name);
        line("for (int64_t coax_vi = 0; coax_vi < " + vn + ".count; coax_vi++) (void)coax_inv_" + tag(p->params[pi].type->elem) + "(" + vn + ".data[coax_vi]);");
      }
    }
  }

  void emit_commit_mark(const ProcDecl *p, const std::string &res_expr) {
    if (!check_binary || !p || p->foreign) return;
    auto id = coverage_ids.find(p);
    if (id == coverage_ids.end()) return;
    const std::string slot = "coax_nc_com[" + std::to_string(id->second) + "] = 1;";
    if (p->ret && p->ret->kind == TypeKind::result) {
      line("if ((" + res_expr + ").tag == 0u) " + slot);
    } else if (p->ret && p->ret->kind == TypeKind::optional) {
      line("if ((" + res_expr + ").tag == 1u) " + slot);
    } else {
      line(slot);
    }
  }

  std::string function(const ProcDecl *p) {
    if (p->foreign && check_binary) {
      if (p->contracts.count == 0) return "\n" + prototype(p) + " {\n  coax_nc_refuse(\"a host procedure\");\n}\n";
      current = p;
      current_ref_mask = 0;
      mapping_active = true; debug_location = p->loc;
      out.clear(); temps.clear(); lowered.clear();
      ret_temp = false; bpf_fail_used = false; indent = 1;
      for (const ContractClause &c : p->contracts) {
        if (c.ensures) continue;
        debug_location = c.loc;
        emit_contract_trap(p, c);
      }
      line("coax_nc_refuse(\"a host procedure\");");
      mapping_active = false;
      std::string s = "\n" + prototype(p) + " {\n";
      for (const std::string &t : temps) s += "  " + t + "\n";
      s += out + "}\n";
      return s;
    }
    if (p->foreign) {
      if (p->contracts.count == 0 || verification || opts.bpf) return "";
      current = p;
      current_ref_mask = 0;
      mapping_active = true; debug_location = p->loc;
      out.clear(); temps.clear(); lowered.clear();
      ret_temp = false; bpf_fail_used = false; indent = 1;
      emit_entry_contracts(p);
      std::string call = proc_name(p) + "(";
      for (int32_t i = 0; i < p->params.count; i++) {
        if (i) call += ", ";
        call += local_name(p->params[i].name);
      }
      call += ")";
      if (p->ret != &T_VOID) {
        ret_temp = true;
        line("coax_ret = " + call + ";");
        emit_ensures_contracts(p, "coax_ret");
        line("return coax_ret;");
      } else {
        line(call + ";");
        emit_ensures_contracts(p, "");
      }
      mapping_active = false;
      std::string s = "\n" + (opts.debug_info ? debug_line(file, p->loc) : "") + foreign_contract_prototype(p) + " {\n";
      if (ret_temp) s += "  " + c_type(p->ret) + " coax_ret;\n";
      for (const std::string &t : temps) s += "  " + t + "\n";
      s += out + "}\n";
      if (opts.debug_info) s += "#line 1 \"<coax-generated>\"\n";
      return s;
    }
    current = p;
    current_ref_mask = by_ref_mask(p);
    if (opts.notes && !verification && !check_binary && file && file->src && file->trap_elide && !p->check_unit &&
        !file->trap_elide->codegen_disabled) {
      auto sit = file->trap_elide->summaries.find(p);
      if (sit != file->trap_elide->summaries.end()) {
        const ProcTrapSummary &ts = sit->second;
        if (ts.elided_count > 0) {
          emit_opt_note(file->src, p->loc, "N0501", "trap-elided", to_std(p->name),
                        "statically proved and elided " + std::to_string(ts.elided_count) + " runtime trap check(s)");
        }
        for (const TrapRetainedSite &rs : ts.retained) {
          if (ts.elided_count > 0 || rs.in_hot_context) {
            emit_opt_note(file->src, rs.loc, "N0502", "trap-retained", to_std(p->name),
                          "retained " + rs.kind + ": prove " + rs.condition + " to elide");
          }
        }
      }
    }
    std::string dec_helper_fn;
    if (needs_decreases_helper(p)) {
      dec_helper_fn = decreases_check_function(p);
    }
    if (opts.notes && opts.optimization >= 1 && !verification && !check_binary && file && file->src) {
      for (int32_t i = 0; i < p->params.count; i++) {
        Type pt = p->params[i].type;
        if (!pt || pt->kind != TypeKind::view || pt->length == 1) continue;
        bool may_alias = false;
        for (int32_t j = 0; j < p->params.count; j++) {
          if (i == j || !p->params[j].type || p->params[j].type->kind != TypeKind::view) continue;
          if (p->params[j].type->elem == pt->elem) { may_alias = true; break; }
        }
        if (may_alias) {
          emit_opt_note(file->src, p->loc, "N0202", "restrict", to_std(p->name),
                        "slice parameter '" + to_std(p->params[i].name) +
                            "' omits __restrict__: writable slice may alias another view parameter of the same element type");
        }
      }
    }
    transaction_locals.clear();
    for(const auto &param:p->params)transaction_locals.push_back({param.name,param.type,true,true});
    mapping_active=true;debug_location=p->loc;
    out.clear();
    temps.clear();
    lowered.clear();
    pf_helper_fns.clear();
    ret_temp = false;
    bpf_fail_used = false;
    indent = 1;
    std::string saved;
    // Emit the body's statements, then wrap them with the temporaries.
    defers.push_back({});
    emit_entry_contracts(p);
    for (const Stmt *c : p->body->body) {
      if (c->kind == StmtKind::defer) defers.back().push_back(c->then_);
      else stmt(c);
    }
    std::vector<const Stmt *> mine = defers.back();
    defers.pop_back();
    for (size_t i = mine.size(); i-- > 0;) stmt(mine[i]);
    if (p->ret == &T_VOID && (has_exit_checks(p) || check_binary)) {
      const bool ended_ret = p->body->body.count > 0 && p->body->body[p->body->body.count - 1]->kind == StmtKind::ret;
      if (!ended_ret) {
        emit_ensures_contracts(p, "");
        emit_commit_mark(p, "");
      }
    }
    std::string body = out;mapping_active=false;
    const bool bpf_top = opts.bpf && (p->bpf_sec.count != 0 || p->export_c);
    std::string s = pf_helper_fns + dec_helper_fn + "\n" + (opts.debug_info ? debug_line(file,p->loc) : "") + prototype(p) + " {\n";
    if (bpf_top) {
      s += "  int coax_bpf_fault_var = 0;\n  int *coax_bpf_fault = &coax_bpf_fault_var;\n";
    }
    if (check_binary) {
      auto id = coverage_ids.find(p);
      if (id != coverage_ids.end()) s += "  coax_nc_cov[" + std::to_string(id->second) + "] = 1;\n";
      if (mutants) s += "  COAX_NM_TICK();\n";
    }
    if (ret_temp) s += "  " + c_type(p->ret) + " coax_ret;\n";
    for (const std::string &t : temps) s += "  " + t + "\n";
    s += body;
    if (opts.bpf && bpf_fail_used) {
      std::string fv = bpf_fail_value(p->ret);
      s += "coax_bpf_fail:\n  " + (fv.empty() ? std::string("return;") : "return " + fv + ";") + "\n";
    }
    s += "}\n";
    if (current_ref_mask && !split && !check_binary) {
      s += prototype(p, false, false) + " { ";
      if (p->ret && p->ret != &T_VOID) s += "return ";
      s += ref_proc_name(p) + "(";
      for (int32_t i = 0; i < p->params.count; i++) {
        if (i) s += ", ";
        if (i < 64 && ((current_ref_mask >> i) & 1u)) s += "&" + local_name(p->params[i].name);
        else s += local_name(p->params[i].name);
      }
      s += "); }\n";
    }
    if (verification && ref_of_wrapper_supported(p)) s += emit_ref_of_wrapper(p);
    if (opts.debug_info) s+="#line 1 \"<coax-generated>\"\n";
    return s;
  }
};

// ---- types: declarations in dependency order ----

// Header composition checks direct C ABI definitions, not logical Coax
// declaration identity. Referenced named types are checked independently by
// TypeWriter::need, so recursive borrowed records require no recursive schema
// expansion. Defaults and checkout paths do not change this C interface.
static std::string header_type_schema(Type t) {
  std::string schema;
  auto part = [&](const std::string &value) {
    schema += std::to_string(value.size()) + ":" + value;
  };
  const bool identity=t->kind==TypeKind::struct_ && t->struct_decl->identity!=0;
  part(identity ? "coax-c-id-lp64-v1" : is_sum(t) ? "coax-c-sum-lp64-v1" : "coax-c-type-v1");
  if(identity) part(std::to_string(t->struct_decl->identity));
  switch (t->kind) {
    case TypeKind::struct_: part("struct"); break;
    case TypeKind::enum_: part("enum"); break;
    case TypeKind::array: part("array"); break;
    case TypeKind::view: part("view"); break;
    case TypeKind::union_: part("union"); break;
    case TypeKind::result: part("result"); break;
    case TypeKind::optional: part("optional"); break;
    default: part("other"); break;
  }
  part(c_type(t));
  part(std::to_string(t->size));
  part(std::to_string(t->align));
  if(is_sum(t)){
    part("u32");part(std::to_string(t->sum_payload_offset));part(std::to_string(sum_count(t)));
    for(int32_t i=0;i<sum_count(t);i++){
      part(std::to_string(i));part(c_type(sum_payload(t,i)));
      if(t->kind==TypeKind::union_)part(to_std(t->union_decl->variants[i].name));
    }
  } else if (t->kind == TypeKind::struct_) {
    part(std::to_string(t->struct_decl->fields.count));
    for (const Field &field : t->struct_decl->fields) {
      part(to_std(field.name));
      part(c_type(field.type));
      part(std::to_string(field.offset));
    }
  } else if (t->kind == TypeKind::enum_) {
    part(c_type(t->elem));
    part(std::to_string(t->enum_decl->members.count));
    for (const EnumMember &member : t->enum_decl->members) {
      part(to_std(member.name));
      part(std::to_string(member.bits));
    }
  } else if (t->kind == TypeKind::array || t->kind == TypeKind::view) {
    part(c_type(t->elem));
    if (t->kind == TypeKind::array) part(std::to_string(t->length));
  }
  return schema;
}

static std::string header_type_definition(Type t, const std::string &definition) {
  static const char hex[] = "0123456789abcdef";
  std::string encoded;
  for (unsigned char byte : header_type_schema(t)) {
    encoded += hex[byte >> 4];
    encoded += hex[byte & 15];
  }
  std::string guard = "COAX_" + c_type(t) + "_DEFINED";
  std::string schema = "COAX_SCHEMA_" + c_type(t) + "_" + encoded;
  return "#ifdef " + guard + "\n#ifndef " + schema +
         "\n#error \"incompatible Coax C type " + c_type(t) + "\"\n#endif\n#else\n#define " +
         guard + "\n#define " + schema + "\n" + definition + "#endif\n";
}

struct TypeWriter {
  std::string out;
  std::vector<Type> done;
  std::unordered_set<const TypeInfo *> done_ptrs;
  std::unordered_set<std::string> done_tags;
  bool header = false;

  static std::string dedup_key(Type t) {
    std::string k;
    k.reserve(32);
    k.push_back((char)t->kind);
    k += tag(t);
    return k;
  }
  bool seen(Type t) {
    if (done_ptrs.count(t)) return true;
    if (t->kind == TypeKind::array || t->kind == TypeKind::view || is_sum(t))
      return done_tags.count(dedup_key(t)) != 0;
    return false;
  }
  void mark_done(Type t) {
    done.push_back(t);
    done_ptrs.insert(t);
    if (t->kind == TypeKind::array || t->kind == TypeKind::view || is_sum(t))
      done_tags.insert(dedup_key(t));
  }

  void need(Type t) {
    if (seen(t)) return;
    if(t->physical) { mark_done(t); need(t->physical); return; }
    switch (t->kind) {
      case TypeKind::struct_: {
        mark_done(t);
        const StructDecl *d = t->struct_decl;
        for (const Field &f : d->fields) if (f.type->kind != TypeKind::view) need(f.type);
        for (const Field &f : d->fields) if (f.type->kind == TypeKind::view) need(f.type);
        std::string definition = "struct coax_" + tag(t) + " {";
        for (const Field &f : d->fields) definition += " " + c_type(f.type) + " " + to_std(f.name) + ";";
        if (!d->fields.count) definition += " char coax_empty;";
        definition += " };\n";
        out += header ? header_type_definition(t, definition) : definition;
        break;
      }
      case TypeKind::union_: case TypeKind::result: case TypeKind::optional: {
        mark_done(t);
        bool payload=false;
        for(int32_t i=0;i<sum_count(t);i++)if(sum_payload(t,i)!=&T_VOID){need(sum_payload(t,i));payload=true;}
        std::string definition="struct "+c_type(t)+" { uint32_t tag;";
        if(payload){
          definition+=" union {";
          for(int32_t i=0;i<sum_count(t);i++)if(sum_payload(t,i)!=&T_VOID)
            definition+=" "+c_type(sum_payload(t,i))+" "+sum_member(i)+";";
          definition+=" } payload;";
        }
        definition+=" };\n";
        out+=header ? header_type_definition(t,definition) : definition;
        break;
      }
      case TypeKind::array: {
        need(t->elem);
        mark_done(t);
        std::string definition = "typedef struct { " + c_type(t->elem) + " e[" + std::to_string(t->length) + "]; } " + c_type(t) + ";\n";
        out += header ? header_type_definition(t, definition) : definition;
        break;
      }
      case TypeKind::view:
        mark_done(t);
        if(is_sum(t->elem)){
          // The sum has a forward alias. Publish its pointer descriptor before
          // walking a recursive union's payloads, which may use this view.
          std::string definition="typedef struct { "+std::string(t->length==1 ? "const " : "")+c_type(t->elem)+" *data; int64_t count; } "+c_type(t)+";\n";
          out+=header ? header_type_definition(t,definition) : definition;
          need(t->elem);break;
        }
        // C needs only the element's name for a pointer; a header still
        // declares the element so the host can use it.
        if (t->elem->kind != TypeKind::struct_ || header) need(t->elem);
        {
          // A view of a scalar is the same in every library, so headers
          // from two libraries can be included together.
          std::string def = "typedef struct { " + std::string(t->length==1 ? "const " : "") + c_type(t->elem) + " *data; int64_t count; } " + c_type(t) + ";\n";
          TypeKind k = t->elem->kind;
          bool shared = k == TypeKind::integer || k == TypeKind::floating || k == TypeKind::bool_;
          if (header) def = header_type_definition(t, def);
          else if (shared) {
            std::string guard = "COAX_" + c_type(t) + "_DEFINED";
            def = "#ifndef " + guard + "\n#define " + guard + "\n" + def + "#endif\n";
          }
          out += def;
        }
        break;
      case TypeKind::enum_: {
        mark_done(t);
        std::string definition = "typedef " + c_type(t->elem) + " " + c_type(t) + ";\n";
        for (const EnumMember &m : t->enum_decl->members)
          definition += "#define COAX_" + (t->scope ? "q" + std::to_string(t->scope) + "_" : std::string()) + to_std(t->enum_decl->name) + "_" + to_std(m.name) + " " + int_text(t, m.bits) + "\n";
        out += header ? header_type_definition(t, definition) : definition;
        break;
      }
      default: break;
    }
  }

  void forward_structs(const File *file) {
    for(const UnionDecl *d:file->unions)out+="typedef struct "+c_type(d->type)+" "+c_type(d->type)+";\n";
    for(Type t:all_composite_types())if(is_sum(t))out+="typedef struct "+c_type(t)+" "+c_type(t)+";\n";
    for (const StructDecl *d : file->structs) if(!d->type->physical)
      out += "typedef struct coax_" + tag(d->type) + " coax_" + tag(d->type) + ";\n";
  }

  // The C compiler checks that Coax's layout is the C layout.
  void sum_layout_asserts(const char *alignment="_Alignof") {
    for(Type t:done)if(is_sum(t)){
      std::string c=c_type(t);
      out+="COAX_LAYOUT(sizeof("+c+") == "+std::to_string(t->size)+" && "+alignment+"("+c+") == "+std::to_string(t->align)+", \"sum layout of "+c+"\");\n";
      out+="COAX_LAYOUT(offsetof("+c+", tag) == 0, \"sum tag of "+c+"\");\n";
      if(t->sum_payload_offset)out+="COAX_LAYOUT(offsetof("+c+", payload) == "+std::to_string(t->sum_payload_offset)+", \"sum payload of "+c+"\");\n";
    }
  }
  void layout_asserts(const File *file) {
    sum_layout_asserts();
    for (const StructDecl *d : file->structs) {
      if(d->type->physical) continue;
      std::string c = c_type(d->type);
      out += "COAX_LAYOUT(sizeof(" + c + ") == " + std::to_string(d->type->size) + " && _Alignof(" + c + ") == " +
             std::to_string(d->type->align) + ", \"layout of " + to_std(d->name) + "\");\n";
      for (const Field &f : d->fields)
        out += "COAX_LAYOUT(offsetof(" + c + ", " + to_std(f.name) + ") == " + std::to_string(f.offset) +
               ", \"offset of " + to_std(d->name) + "." + to_std(f.name) + "\");\n";
    }
  }
};

static std::string transaction_captures(const std::vector<Type> &types) {
  std::map<std::string,Type> needed;
  for(Type type:types)if(transaction_views(type))needed.emplace(transaction_capture_name(type),type);
  std::string out;
  for(const auto &[name,type]:needed)out+="static void "+name+"(coax_tx_context *, const "+c_type(type)+" *, int);\n";
  for(const auto &[name,type]:needed){
    out+="static void "+name+"(coax_tx_context *tx, const "+c_type(type)+" *value, int line) {\n";
    out+="  if (!coax_txr_depth(++tx->depth)) coax_trap(\"transaction traversal limit\",line);\n";
    if(type->kind==TypeKind::view){
      out+="  static char type_tag;\n";
      out+="  if (coax_tx_save(tx,value->data,value->count,(int64_t)sizeof(*value->data),line,&type_tag)) {\n";
      if(transaction_views(type->elem))out+="    for (int64_t i=0;i<value->count;i++) "+transaction_capture_name(type->elem)+"(tx,&value->data[i],line);\n";
      out+="  }\n";
    }else if(type->kind==TypeKind::array){
      out+="  for (int64_t i=0;i<"+std::to_string(type->length)+";i++) "+transaction_capture_name(type->elem)+"(tx,&value->e[i],line);\n";
    }else if(type->kind==TypeKind::struct_){
      for(const auto &field:type->struct_decl->fields)if(transaction_views(field.type))
        out+="  "+transaction_capture_name(field.type)+"(tx,&value->"+to_std(field.name)+",line);\n";
    }else if(is_sum(type)){
      out+="  if (value->tag >= "+std::to_string(sum_count(type))+") coax_trap(\"invalid sum tag\",line);\n  switch (value->tag) {\n";
      for(int32_t i=0;i<sum_count(type);i++)if(transaction_views(sum_payload(type,i)))
        out+="    case "+std::to_string(i)+": "+transaction_capture_name(sum_payload(type,i))+"(tx,&value->payload."+sum_member(i)+",line); break;\n";
      out+="    default: break;\n  }\n";
    }
    out+="  tx->depth--;\n}\n";
  }
  return out;
}

void collect_types(const File *file, std::vector<Type> *types) {
  std::unordered_set<const TypeInfo *> seen_ptr;
  std::unordered_set<std::string> seen_arr, seen_view;
  seen_ptr.reserve((size_t)file->structs.count + (size_t)file->enums.count + (size_t)file->unions.count + all_composite_types().size() + 16);
  auto add = [&](Type t) {
    if (t->physical) return;
    if (!seen_ptr.insert(t).second) return;
    if (t->kind == TypeKind::array) { if (!seen_arr.insert(tag(t)).second) return; }
    else if (t->kind == TypeKind::view) { if (!seen_view.insert(tag(t)).second) return; }
    types->push_back(t);
  };
  for (const StructDecl *d : file->structs) add(d->type);
  for (const EnumDecl *d : file->enums) add(d->type);
  for (const UnionDecl *d : file->unions) add(d->type);
  for (Type t : all_composite_types()) add(t);
}

// Each type's print and enum-conversion helpers. With `uses` (the C that
// calls them), only the helpers that C reaches are kept, through the helpers
// they call in turn: a type that is never printed or converted to gets none
// (ax-library-check-cache).
std::string show_functions(const File *file, Emitter &em, const std::string *uses = nullptr, std::string *protos_out = nullptr, const std::vector<Type> *cached = nullptr) {
  std::vector<Type> owned;
  if (!cached) { collect_types(file, &owned); cached = &owned; }
  const std::vector<Type> &types = *cached;
  struct Item { std::string protos, bodies; std::vector<std::string> names; };
  std::vector<Item> items;
  // --split: defined once, in the shared unit, for every unit (#12938).
  const std::string local = em.split ? "" : "static ";
  for (Type t : types) {
    items.emplace_back();
    std::string &protos = items.back().protos, &bodies = items.back().bodies;
    std::string c = c_type(t), tg = tag(t);
    items.back().names = {"coax_show_" + tg, "coax_to_" + tg};
    if (t->kind == TypeKind::enum_) {
      protos += local + "void coax_show_" + tg + "(" + c + " v);\n";
      bodies += local + "void coax_show_" + tg + "(" + c + " v) {\n  switch (v) {\n";
      for (const EnumMember &m : t->enum_decl->members)
        bodies += "    case " + int_text(t, m.bits) + ": fputs(\"" + to_std(m.name) + "\", stdout); return;\n";
      bodies += "    default: break;\n  }\n  fputs(\"" + to_std(t->enum_decl->name) + "(\", stdout); " +
                (t->elem->is_signed ? "coax_print_int((int64_t)v);" : "coax_print_uint((uint64_t)v);") +
                " fputc(')', stdout);\n}\n";
      // Checked conversion from an integer: it must name a member.
      bodies += local + c + " coax_to_" + tg + "(int64_t s, uint64_t u, int is_signed, int32_t l) {\n";
      for (const EnumMember &m : t->enum_decl->members) {
        bool negative = t->elem->is_signed && (int64_t)m.bits < 0;
        if (negative) bodies += "  if (is_signed && s == INT64_C(" + std::to_string((int64_t)m.bits) + ")) return " + int_text(t, m.bits) + ";\n";
        else bodies += "  if (is_signed ? (s >= 0 && (uint64_t)s == UINT64_C(" + std::to_string(m.bits) + ")) : u == UINT64_C(" +
                       std::to_string(m.bits) + ")) return " + int_text(t, m.bits) + ";\n";
      }
      bodies += "  coax_trap(\"value is not a member of enum " + to_std(t->enum_decl->name) + "\", l);\n  return 0;\n}\n";
      protos += local + c + " coax_to_" + tg + "(int64_t s, uint64_t u, int is_signed, int32_t l);\n";
      continue;
    }
    protos += local + "void coax_show_" + tg + "(const " + c + " *v);\n";
    bodies += local + "void coax_show_" + tg + "(const " + c + " *v) {\n";
    if(is_sum(t)){
      bodies+="  switch(v->tag) {\n";
      for(int32_t i=0;i<sum_count(t);i++){
        Type payload=sum_payload(t,i);
        std::string label=t->kind==TypeKind::union_ ? to_std(t->union_decl->variants[i].name) : t->kind==TypeKind::result ? (i==0?"ok":"err") : (i==0?"none":"some");
        bodies+="  case "+std::to_string(i)+": fputs(\""+label+"\", stdout);";
        if(payload!=&T_VOID)bodies+=" fputc('(', stdout); "+em.show_call(payload,"v->payload."+sum_member(i),false)+"; fputc(')', stdout);";
        bodies+=" return;\n";
      }
      bodies+="  default: coax_trap(\"invalid sum tag\",0);\n  }\n";
    } else if (t->kind == TypeKind::struct_) {
      const StructDecl *d = t->struct_decl;
      bodies += "  fputs(\"" + to_std(d->name) + ".{\", stdout);\n";
      for (int32_t i = 0; i < d->fields.count; i++) {
        const Field &f = d->fields[i];
        bodies += "  fputs(\"" + std::string(i ? ", " : "") + to_std(f.name) + " = \", stdout); " +
                  em.show_call(f.type, "v->" + to_std(f.name), false) + ";\n";
      }
      bodies += "  fputc('}', stdout);\n";
    } else {
      std::string n = t->kind == TypeKind::array ? std::to_string(t->length) : "v->count";
      std::string el = t->kind == TypeKind::array ? "v->e[i]" : "v->data[i]";
      bodies += "  fputc('[', stdout);\n  for (int64_t i = 0; i < " + n + "; i++) {\n    if (i) fputs(\", \", stdout);\n    " +
                em.show_call(t->elem, el, false) + ";\n  }\n  fputc(']', stdout);\n";
    }
    bodies += "}\n";
  }
  std::vector<bool> kept(items.size(), !uses);
  if (uses) {
    // A helper's name is used when it appears followed by '(' in kept C.
    auto calls = [](const std::string &text, const std::string &name) {
      for (size_t at = text.find(name); at != std::string::npos; at = text.find(name, at + 1))
        if (at + name.size() < text.size() && text[at + name.size()] == '(' &&
            (at == 0 || !(isalnum((unsigned char)text[at - 1]) || text[at - 1] == '_')))
          return true;
      return false;
    };
    // The same answer in one pass over each text (#12925: searching the
    // whole program's C once per helper name took seconds): every identifier
    // that starts where no identifier character precedes it and is followed
    // by '(' is a call; a helper is kept when one of its names is called.
    auto ident = [](char c) { return isalnum((unsigned char)c) || c == '_'; };
    std::unordered_map<std::string_view, std::vector<size_t>> named;
    named.reserve(items.size() * 2 + 16);
    bool plain = true;
    for (size_t i = 0; i < items.size(); i++)
      for (const std::string &name : items[i].names) {
        plain = plain && !name.empty() && std::all_of(name.begin(), name.end(), ident);
        named[std::string_view(name)].push_back(i);
      }
    std::vector<const std::string *> pending{uses};
    while (!pending.empty()) {
      const std::string *text = pending.back();
      pending.pop_back();
      if (!plain) {
        for (size_t i = 0; i < items.size(); i++) {
          if (kept[i]) continue;
          for (const std::string &name : items[i].names)
            if (calls(*text, name)) { kept[i] = true; pending.push_back(&items[i].bodies); break; }
        }
        continue;
      }
      const std::string &t = *text;
      const char *data = t.data();
      const size_t sz = t.size();
      for (size_t at = 0; at < sz;) {
        if (!ident(data[at]) || (at > 0 && ident(data[at - 1]))) { at++; continue; }
        size_t end = at + 1;
        while (end < sz && ident(data[end])) end++;
        if (end < sz && data[end] == '(' && end - at > 8 && data[at] == 'c' && memcmp(data + at, "coax_", 5) == 0) {
          auto found = named.find(std::string_view(data + at, end - at));
          if (found != named.end())
            for (size_t i : found->second)
              if (!kept[i]) { kept[i] = true; pending.push_back(&items[i].bodies); }
        }
        at = end;
      }
    }
  }
  std::string protos, bodies;
  for (size_t i = 0; i < items.size(); i++) if (kept[i]) { protos += items[i].protos; bodies += items[i].bodies; }
  if (protos_out) { *protos_out = protos; return bodies; }
  return protos + bodies;
}

template <typename F>
static void scan_coax_calls(const std::string &text, F &&on_call) {
  auto ident = [](char c) { return isalnum((unsigned char)c) || c == '_'; };
  const char *data = text.data();
  const size_t sz = text.size();
  for (size_t at = 0; at < sz;) {
    if (!ident(data[at]) || (at > 0 && ident(data[at - 1]))) { at++; continue; }
    size_t end = at + 1;
    while (end < sz && ident(data[end])) end++;
    if (end < sz && data[end] == '(' && end - at > 8 && data[at] == 'c' && memcmp(data + at, "coax_", 5) == 0)
      on_call(std::string_view(data + at, end - at));
    at = end;
  }
}

std::string view_helpers(const std::string *uses = nullptr, bool bpf = false) {
  std::unordered_set<std::string_view> called;
  if (uses) {
    called.reserve(512);
    scan_coax_calls(*uses, [&](std::string_view sv) { called.insert(sv); });
  }
  auto want = [&](const std::string &name) { return !uses || called.count(std::string_view(name)) != 0; };
  std::string s;
  std::unordered_set<std::string> emitted;
  for (Type t : all_composite_types()) {
    if (t->kind != TypeKind::view) continue;
    std::string tg = tag(t);
    if (!emitted.insert(tg).second) continue;
    std::string c = c_type(t), e = (t->length==1 ? "const " : "") + c_type(t->elem);
    if (t->elem == &T_U8 && !bpf) {
      std::string sb = "coax_string_of_bytes" + std::string(t->length==1 ? "_readonly" : "");
      if (want(sb))
        s += "static inline coax_string " + sb + "(" + c + " v) { coax_string s = {(const char *)v.data, v.count}; return s; }\n";
    }
    std::string fe = "coax_elem_" + tg;
    if (want(fe)) {
      if (bpf) {
        s += "COAX_BPF_INLINE " + e + " *" + fe + "_(" + c + " v, int64_t i, int32_t l, int *coax_bpf_fault) { (void)l; return &v.data[coax_index(i, v.count, l)]; }\n";
        s += "#define " + fe + "(v, i, l) " + fe + "_(v, i, l, coax_bpf_fault)\n";
      } else {
        s += "static inline " + e + " *" + fe + "(" + c + " v, int64_t i, int32_t l) { return &v.data[coax_index(i, v.count, l)]; }\n";
      }
    }
    std::string fm = "coax_mkview_" + tg;
    if (want(fm)) {
      if (bpf) {
        s += "COAX_BPF_INLINE " + c + " " + fm + "_(" + e + " *data, int64_t n, int64_t lo, int64_t hi, int32_t l, int *coax_bpf_fault) {\n"
             "  (void)l; coax_slice_check(lo, hi, n, l);\n  if (*coax_bpf_fault) { " + c + " z = {NULL, 0}; return z; }\n"
             "  " + c + " r = {data + lo, hi - lo};\n  return r;\n}\n";
        s += "#define " + fm + "(data, n, lo, hi, l) " + fm + "_(data, n, lo, hi, l, coax_bpf_fault)\n";
      } else {
        s += "static inline " + c + " " + fm + "(" + e + " *data, int64_t n, int64_t lo, int64_t hi, int32_t l) {\n"
             "  coax_slice_check(lo, hi, n, l);\n  " + c + " r = {data + lo, hi - lo};\n  return r;\n}\n";
      }
    }
    std::string fr = "coax_reslice_" + tg;
    if (want(fr)) {
      if (bpf) {
        s += "COAX_BPF_INLINE " + c + " " + fr + "_(" + c + " v, int64_t lo, int64_t hi, int32_t l, int *coax_bpf_fault) {\n"
             "  (void)l; coax_slice_check(lo, hi, v.count, l);\n  if (*coax_bpf_fault) { " + c + " z = {NULL, 0}; return z; }\n"
             "  " + c + " r = {v.data + lo, hi - lo};\n  return r;\n}\n";
        s += "#define " + fr + "(v, lo, hi, l) " + fr + "_(v, lo, hi, l, coax_bpf_fault)\n";
      } else {
        s += "static inline " + c + " " + fr + "(" + c + " v, int64_t lo, int64_t hi, int32_t l) {\n"
             "  coax_slice_check(lo, hi, v.count, l);\n  " + c + " r = {v.data + lo, hi - lo};\n  return r;\n}\n";
      }
    }
  }
  return s;
}

TypeWriter header_types(const File *file);
bool host_default(Type t);

std::string init_functions(const File *file, Emitter &em, std::string *protos_out = nullptr, const std::vector<Type> *cached = nullptr,
                           const std::string *uses = nullptr, bool keep_host_defaults = false) {
  std::vector<Type> owned;
  if (!cached) { collect_types(file, &owned); cached = &owned; }
  const std::vector<Type> &types = *cached;
  const std::string local = em.split ? "" : "static ";  // --split: one definition (#12938)
  std::vector<Type> init_types;
  std::vector<std::string> init_tags;
  init_types.reserve(types.size());
  init_tags.reserve(types.size());
  std::unordered_map<std::string, size_t> by_initp, by_init;
  for (Type t : types) {
    if (!needs_init(t)) continue;
    size_t idx = init_types.size();
    std::string tg = tag(t);
    by_initp.emplace("coax_initp_" + tg, idx);
    by_init.emplace("coax_init_" + tg, idx);
    init_types.push_back(t);
    init_tags.push_back(std::move(tg));
  }
  const size_t m = init_types.size();
  std::vector<bool> keep_p(m, !uses), keep_v(m, !uses);
  std::vector<std::string> body_p(m);
  auto emit_one_p = [&](size_t idx) -> const std::string & {
    if (!body_p[idx].empty()) return body_p[idx];
    Type t = init_types[idx];
    std::string c = c_type(t);
    const std::string &tg = init_tags[idx];
    std::string b = local + "void coax_initp_" + tg + "(" + c + " *v) {\n  " +
                    std::string(em.opts.freestanding ? "coax_fs_memset" : "memset") + "(v, 0, sizeof *v);\n";
    if (t->kind == TypeKind::struct_) {
      for (const Field &f : t->struct_decl->fields) {
        if (f.init) b += "  v->" + to_std(f.name) + " = " + em.ex(f.init) + ";\n";
        else if (needs_init(f.type)) b += "  coax_initp_" + tag(f.type) + "(&v->" + to_std(f.name) + ");\n";
      }
    } else {
      b += "  for (int64_t i = 0; i < " + std::to_string(t->length) + "; i++) coax_initp_" + tag(t->elem) + "(&v->e[i]);\n";
    }
    b += "}\n";
    body_p[idx] = std::move(b);
    return body_p[idx];
  };
  if (uses) {
    std::vector<size_t> queue;
    auto mark_p = [&](size_t idx) { if (!keep_p[idx]) { keep_p[idx] = true; queue.push_back(idx); } };
    auto mark_v = [&](size_t idx) { keep_v[idx] = true; mark_p(idx); };
    std::unordered_map<std::string_view, size_t> sv_p, sv_v;
    sv_p.reserve(m + 8); sv_v.reserve(m + 8);
    for (const auto &[k, idx] : by_initp) sv_p.emplace(std::string_view(k), idx);
    for (const auto &[k, idx] : by_init) sv_v.emplace(std::string_view(k), idx);
    auto scan_text = [&](const std::string &text) {
      scan_coax_calls(text, [&](std::string_view name) {
        auto ip = sv_p.find(name);
        if (ip != sv_p.end()) { mark_p(ip->second); return; }
        auto iv = sv_v.find(name);
        if (iv != sv_v.end()) mark_v(iv->second);
      });
    };
    scan_text(*uses);
    if (keep_host_defaults) {
      for (Type ht : header_types(file).done) {
        if (!host_default(ht)) continue;
        auto it = by_init.find("coax_init_" + tag(ht));
        if (it != by_init.end()) mark_v(it->second);
      }
    }
    for (size_t head = 0; head < queue.size(); head++) {
      const std::string &b = emit_one_p(queue[head]);
      scan_text(b);
    }
  } else {
    for (size_t idx = 0; idx < m; idx++) emit_one_p(idx);
  }
  std::string protos, bodies;
  for (size_t idx = 0; idx < m; idx++) {
    if (!keep_p[idx] && !keep_v[idx]) continue;
    Type t = init_types[idx];
    std::string c = c_type(t);
    const std::string &tg = init_tags[idx];
    protos += local + "void coax_initp_" + tg + "(" + c + " *v);\n";
    bodies += emit_one_p(idx);
    if (keep_v[idx]) {
      protos += local + c + " coax_init_" + tg + "(void);\n";
      bodies += local + c + " coax_init_" + tg + "(void) {\n  " + c + " v;\n  coax_initp_" + tg + "(&v);\n  return v;\n}\n";
    }
  }
  if (protos_out) { *protos_out = protos; return bodies; }
  return protos + bodies;
}

std::string invariant_functions(const File *file, Emitter &em, std::string *protos_out, const std::vector<Type> *cached = nullptr,
                                const std::string *uses = nullptr) {
  if (protos_out) protos_out->clear();
  if (em.opts.bpf || !file || !file->has_contracts) return "";
  std::vector<Type> owned;
  if (!cached) { collect_types(file, &owned); cached = &owned; }
  const std::vector<Type> &types = *cached;
  const std::string local = em.split ? "" : "static ";
  std::vector<Type> inv_types;
  std::vector<std::string> inv_tags;
  std::unordered_map<std::string, size_t> by_inv;
  for (Type t : types) {
    if (!t || t->physical || !type_has_struct_invariant(t)) continue;
    size_t idx = inv_types.size();
    std::string tg = tag(t);
    by_inv.emplace("coax_inv_" + tg, idx);
    inv_types.push_back(t);
    inv_tags.push_back(std::move(tg));
  }
  const size_t m = inv_types.size();
  if (m == 0) return "";
  std::vector<bool> keep(m, !uses);
  std::vector<std::string> body_inv(m);
  auto emit_one = [&](size_t idx) -> const std::string & {
    if (!body_inv[idx].empty()) return body_inv[idx];
    Type t = inv_types[idx];
    std::string c = c_type(t);
    const std::string &tg = inv_tags[idx];
    const ProcDecl *prev_cur = em.current;
    const uint64_t prev_rmask = em.current_ref_mask;
    const bool prev_map = em.mapping_active;
    const Loc prev_loc = em.debug_location;
    em.current = nullptr;
    em.current_ref_mask = 0;
    em.mapping_active = true;
    em.out.clear();
    em.temps.clear();
    em.lowered.clear();
    em.indent = 1;
    if (t->kind == TypeKind::array) {
      em.line("for (int64_t coax_ii = 0; coax_ii < " + std::to_string(t->length) + "; coax_ii++) (void)coax_inv_" + tag(t->elem) + "(l_self.e[coax_ii]);");
    } else if (t->kind == TypeKind::optional) {
      em.line("if (l_self.tag == 1u) (void)coax_inv_" + tag(t->elem) + "(l_self.payload.v1);");
    } else if (t->kind == TypeKind::result) {
      if (type_has_struct_invariant(t->elem))
        em.line("if (l_self.tag == 0u) (void)coax_inv_" + tag(t->elem) + "(l_self.payload.v0);");
      if (type_has_struct_invariant(t->sum_error))
        em.line("if (l_self.tag == 1u) (void)coax_inv_" + tag(t->sum_error) + "(l_self.payload.v1);");
    } else if (t->kind == TypeKind::union_ && t->union_decl) {
      for (const UnionVariant &v : t->union_decl->variants) {
        if (v.type && v.type != &T_VOID && type_has_struct_invariant(v.type))
          em.line("if (l_self.tag == " + std::to_string(v.ordinal) + "u) (void)coax_inv_" + tag(v.type) + "(l_self.payload.v" + std::to_string(v.ordinal) + ");");
      }
    } else if (t->kind == TypeKind::struct_ && t->struct_decl) {
      const StructDecl *d = t->struct_decl;
      for (const Field &f : d->fields) {
        if (type_has_struct_invariant(f.type))
          em.line("(void)coax_inv_" + tag(f.type) + "(l_self." + to_std(f.name) + ");");
      }
      for (const ContractClause &cl : d->invariants) {
        em.debug_location = cl.loc;
        std::string cond = em.condition(cl.expr);
        const std::string what = "struct #invariant failed in '" + escape_path(to_std(d->name)) + "'";
        em.line("if (!" + cond + ") coax_trap(\"" + what + "\", " + std::to_string(cl.loc.line) + ");");
      }
    }
    std::string fn = local + c + " coax_inv_" + tg + "(" + c + " l_self) {\n";
    for (const std::string &tp : em.temps) fn += "  " + tp + "\n";
    fn += em.out + "  return l_self;\n}\n";
    em.current = prev_cur;
    em.current_ref_mask = prev_rmask;
    em.mapping_active = prev_map;
    em.debug_location = prev_loc;
    body_inv[idx] = std::move(fn);
    return body_inv[idx];
  };
  if (uses) {
    std::vector<size_t> queue;
    std::unordered_map<std::string_view, size_t> sv_inv;
    sv_inv.reserve(m + 8);
    for (const auto &[k, idx] : by_inv) sv_inv.emplace(std::string_view(k), idx);
    auto scan_text = [&](const std::string &text) {
      scan_coax_calls(text, [&](std::string_view name) {
        auto it = sv_inv.find(name);
        if (it != sv_inv.end() && !keep[it->second]) {
          keep[it->second] = true;
          queue.push_back(it->second);
        }
      });
    };
    scan_text(*uses);
    for (size_t head = 0; head < queue.size(); ++head) {
      const std::string &b = emit_one(queue[head]);
      scan_text(b);
    }
  } else {
    for (size_t idx = 0; idx < m; ++idx) emit_one(idx);
  }
  std::string protos, bodies;
  for (size_t idx = 0; idx < m; ++idx) {
    if (!keep[idx]) continue;
    Type t = inv_types[idx];
    std::string c = c_type(t);
    const std::string &tg = inv_tags[idx];
    protos += local + c + " coax_inv_" + tg + "(" + c + " l_self);\n";
    bodies += emit_one(idx);
  }
  if (protos_out) { *protos_out = protos; return bodies; }
  return protos + bodies;
}

// The types a --library header declares: those the exported and foreign
// procedures use, and everything they contain.
TypeWriter header_types(const File *file) {
  TypeWriter types;
  types.header = true;
  for (const ProcDecl *p : file->procs) {
    // A #foreign prototype names its view parameters' types too.
    if ((!p->export_c && !p->foreign) || p->check_unit) continue;
    types.need(p->ret);
    for (const Param &prm : p->params) types.need(prm.type);
  }
  return types;
}

// A header type a host constructs: a struct or array with a declared default.
bool host_default(Type t) {
  return (t->kind == TypeKind::struct_ || t->kind == TypeKind::array) && needs_init(t);
}

// State construction for hosts (spec 17.2): each header type with a declared
// default gets coax_default_T(T *p), which writes those defaults in place over
// any bytes, so a host's zeroed or reused state starts as `s: [1] T` does
// natively. In place, because a state can be larger than a host's stack.
// Weak, because two units that share a type both define it, identically.
std::string state_defaults(const File *file, Emitter &em) {
  std::string protos, bodies;
  for (Type t : header_types(file).done) {
    if (!host_default(t)) continue;
    std::string c = c_type(t), tg = tag(t);
    protos += "void coax_default_" + tg + "(" + c + " *p);\n";
    bodies += "__attribute__((weak)) void coax_default_" + tg + "(" + c + " *p) {\n  " +
              std::string(em.opts.freestanding ? "coax_fs_memset" : "memset") + "(p, 0, sizeof *p);\n";
    if (t->kind == TypeKind::struct_) {
      for (const Field &f : t->struct_decl->fields) {
        if (f.init) bodies += "  p->" + to_std(f.name) + " = " + em.ex(f.init) + ";\n";
        else if (needs_init(f.type)) bodies += "  coax_default_" + tag(f.type) + "(&p->" + to_std(f.name) + ");\n";
      }
    } else {
      bodies += "  for (int64_t i = 0; i < " + std::to_string(t->length) + "; i++) coax_default_" + tag(t->elem) + "(&p->e[i]);\n";
    }
    bodies += "}\n";
  }
  if (bodies.empty()) return "";
  return "\n/* Struct defaults for hosts: coax_default_T writes T's declared defaults in place. */\n" + protos + bodies;
}

std::string escape_path(const std::string &path) {
  std::string s;
  for (unsigned char c : path) {
    if (c < 0x20 || c >= 0x7f) {
      char octal[5];snprintf(octal,sizeof octal,"\\%03o",c);s+=octal;
    } else {
      if (c == '"' || c == '\\') s += '\\';
      s += (char)c;
    }
  }
  return s;
}

}  // namespace

static std::string source_runtime(const File *file, bool verification = false, bool freestanding = false, bool no_float = false) {
  if (file->src->units.size()<2 && !verification) return freestanding ? freestanding_runtime(no_float) : std::string(RUNTIME);
  std::string out="struct coax_source_range { int first, last, base, fixed; const char *path; };\n";
  if (verification) {
    const std::string &path = file->src->units.empty() ? file->src->path : file->src->units.front()->canonical;
    out += "static const char *coax_verification_source_path = \"" + escape_path(path) + "\";\n";
  }
  out+="static const struct coax_source_range coax_source_ranges[] = {\n";
  auto range=[&](int first,int last,int base,bool fixed,const std::string &path) {
    out+="  {"+std::to_string(first)+","+std::to_string(last)+","+std::to_string(base)+","+(fixed?"1":"0")+",\""+escape_path(path)+"\"},\n";
  };
  for (const auto &r:file->src->generated) {
    int first=1+(int)std::count(file->src->text.begin(),file->src->text.begin()+r.start,'\n');
    int last=1+(int)std::count(file->src->text.begin(),file->src->text.begin()+r.end,'\n');
    auto point=source_point(file->src,r.directive);
    const SourceUnit *unit = verification ? source_unit_at(file->src, r.directive) : nullptr;
    range(first,last,point.loc.line,true,unit ? unit->canonical : point.path);
  }
  for (const auto &unit:file->src->units) {
    int count=(int)std::count(file->src->text.begin()+unit->begin,file->src->text.begin()+unit->end,'\n');
    range(unit->first_line,unit->first_line+std::max(1,count)-1,1,false,verification ? unit->canonical : unit->path);
  }
  out+="};\nstatic const struct coax_source_range *coax_find_source(int line) {\n";
  out+="  for (unsigned i=0;i<sizeof(coax_source_ranges)/sizeof(coax_source_ranges[0]);i++) if (line>=coax_source_ranges[i].first && line<=coax_source_ranges[i].last) return &coax_source_ranges[i];\n  return 0;\n}\n";
  out+="static const char *coax_path_for(int line) { const struct coax_source_range *r=coax_find_source(line); return r?r->path:"+
       std::string(verification ? "coax_verification_source_path" : "coax_source_path")+"; }\n";
  out+="static int coax_line_for(int line) { const struct coax_source_range *r=coax_find_source(line); return r?(r->fixed?r->base:r->base+line-r->first):line; }\n";
  std::string runtime = freestanding ? freestanding_runtime(no_float) : std::string(RUNTIME);
  std::string needle="coax_source_path, line, what";
  runtime.replace(runtime.find(needle),needle.size(),"coax_path_for(line), coax_line_for(line), what");
  if (verification) {
    const std::string trap = "COAX_NORETURN static void coax_trap(const char *what, int32_t line) {";
    const std::string handler =
        "typedef void (*Coax_VerificationTrapHandler_v1)(const char *, int64_t, const char *, int64_t, int64_t);\n"
        "static Coax_VerificationTrapHandler_v1 coax_verification_trap_handler_v1;\n"
        "void coax_verification_set_trap_v1(Coax_VerificationTrapHandler_v1 handler) { coax_verification_trap_handler_v1 = handler; }\n\n";
    size_t at = runtime.find(trap);
    runtime.insert(at, handler);
    const std::string flush = "  fflush(stdout);\n";
    at = runtime.find(flush, at + handler.size()) + flush.size();
    runtime.insert(at,
        "  if (coax_verification_trap_handler_v1) {\n"
        "    const char *path = coax_path_for(line);\n"
        "    coax_verification_trap_handler_v1(what, (int64_t)strlen(what), path, (int64_t)strlen(path), coax_line_for(line));\n"
        "  }\n");
  }
  return out+runtime;
}

#ifndef COAX_BOOTSTRAP_IMPORTER
static std::string emit_gpu_compute(const File *file, const EmitOptions &opts, bool metal) {
  if (!file || !file->check_input || !file->src) return "";
  auto &ag_nodes = file->check_input->ag_nodes;
  const auto &ag_types = file->check_input->ag_types;
  const auto &objs = file->check_input->objects;
  const size_t n_nodes = ag_nodes.size();
  const size_t n_types = ag_types.size();
  for (const ProcDecl *p : file->procs) {
    if (p && p->check_unit && p->ck_id > 0 && (size_t)p->ck_id < n_nodes)
      ag_nodes[(size_t)p->ck_id].flags |= 512ull;
  }
  for (size_t id = 1; id < n_nodes && id < objs.size(); id++) {
    const uint32_t k = ag_nodes[id].kind;
    if (((k >= 16u && k <= 39u) || k == 87u) && objs[id]) {
      const Expr *e = static_cast<const Expr *>(objs[id]);
      const uint32_t want_k = e->kind == ExprKind::hole ? 87u : (uint32_t)e->kind + 16u;
      if (want_k != k) {
        ag_nodes[id].kind = want_k;
        if (e->type && e->type->ck_id > 0) ag_nodes[id].type = e->type->ck_id;
        ag_nodes[id].a = 0; ag_nodes[id].b = 0; ag_nodes[id].c = 0;
        if (e->kind == ExprKind::int_lit || e->kind == ExprKind::bool_lit || e->kind == ExprKind::enum_value)
          ag_nodes[id].value = e->int_value;
        else if (e->kind == ExprKind::float_lit)
          memcpy(&ag_nodes[id].floating, &e->float_value, 8);
        else if (e->kind == ExprKind::string_lit)
          ag_nodes[id].name = {e->text.data, e->text.count};
      }
    }
  }
  std::vector<int64_t> file_procs;
  file_procs.reserve((size_t)file->procs.count);
  for (const ProcDecl *p : file->procs) {
    if (p && !p->check_unit && p->ck_id > 0 && (size_t)p->ck_id < n_nodes)
      file_procs.push_back(p->ck_id);
  }
  std::vector<uint8_t> warp_kind(std::max<size_t>(1, n_nodes), 0u);
  std::vector<int64_t> warp_val(std::max<size_t>(1, n_nodes), 0);
  auto set_wk = [&](int32_t id, uint8_t wk, int64_t wv = 0) {
    if (id > 0 && (size_t)id < n_nodes) { warp_kind[(size_t)id] = wk; warp_val[(size_t)id] = wv; }
  };
  for (const Stmt *s : g_warp.lane_loops) if (s) set_wk(s->ck_id, 1);
  for (const Stmt *s : g_warp.lane_arrays) if (s) set_wk(s->ck_id, 2);
  for (const auto &[s, sz] : g_warp.thread_loops) if (s) set_wk(s->ck_id, 3, sz);
  for (const auto &[s, sz] : g_warp.thread_arrays) if (s) set_wk(s->ck_id, 4, sz);
  for (const Stmt *s : g_warp.shared_decls) if (s) set_wk(s->ck_id, 5);
  for (const Stmt *s : g_warp.accumulators) if (s) set_wk(s->ck_id, 6);
  for (const auto &[e, k] : g_warp.lane_index) if (e) set_wk(e->ck_id, 7, k);
  for (const auto &[e, k] : g_warp.thread_index) if (e) set_wk(e->ck_id, 8, k);
  for (const Expr *e : g_warp.mma_calls) if (e) set_wk(e->ck_id, 9);
  for (const auto &[e, kind] : g_warp.apple_calls) if (e) set_wk(e->ck_id, 10, kind);
  for (const ProcDecl *p : g_warp.warp_kernels) if (p) set_wk(p->ck_id, 11);
  for (const auto &[p, sz] : g_warp.group_kernels) if (p) set_wk(p->ck_id, 12, sz);

  std::vector<int64_t> shared_off(std::max<size_t>(1, n_nodes), 0), shared_len(std::max<size_t>(1, n_nodes), 0), shared_list;
  for (const auto &[p, decls] : g_warp.shared_arrays) {
    if (!p || p->ck_id <= 0 || (size_t)p->ck_id >= n_nodes) continue;
    const size_t off = shared_list.size();
    for (const Stmt *d : decls) if (d && d->ck_id > 0 && (size_t)d->ck_id < n_nodes) shared_list.push_back(d->ck_id);
    shared_off[(size_t)p->ck_id] = (int64_t)off;
    shared_len[(size_t)p->ck_id] = (int64_t)(shared_list.size() - off);
  }

  std::vector<uint8_t> elide_flags(std::max<size_t>(1, n_nodes), 0u);
  if (!opts.bpf && file->trap_elide && !file->trap_elide->codegen_disabled) {
    for (const Expr *e : file->trap_elide->elided_exprs)
      if (e && e->ck_id > 0 && (size_t)e->ck_id < n_nodes) elide_flags[(size_t)e->ck_id] |= 1u;
    for (const Stmt *s : file->trap_elide->elided_assigns)
      if (s && s->ck_id > 0 && (size_t)s->ck_id < n_nodes) elide_flags[(size_t)s->ck_id] |= 2u;
  }

  const size_t proc_cap = std::max<size_t>(4, file_procs.size() + 4);
  std::vector<uint8_t> seen_scratch(std::max<size_t>(1, n_nodes), 0u), res_kind(std::max<size_t>(1, n_nodes), 0u), nflags(std::max<size_t>(1, n_nodes), 0u);
  std::vector<int64_t> res_target(std::max<size_t>(1, n_nodes), 0);
  std::vector<int32_t> callee_pidx(std::max<size_t>(1, n_nodes), -1);
  std::vector<coax_t_EGN_NIv> node_iv(std::max<size_t>(1, n_nodes));
  std::vector<int64_t> procs_out(proc_cap, 0), nprocs_out(1, 0), pre_note_end(1, 0), proc_note_end(proc_cap, 0);
  std::vector<uint64_t> ro_masks(proc_cap, 0), narrow_guards(proc_cap, 0);
  std::vector<uint8_t> has_narrow(proc_cap, 0u);
  std::vector<int64_t> type_scratch(std::max<size_t>(64, 2 * n_types), 0);
  std::vector<coax_t_EGN_NoteState> nst(1);

  size_t note_cap = opts.notes ? 1024 : 8, nbuf_cap = opts.notes ? 131072 : 64;
  size_t nproto_cap = 65536, fns_cap = 1048576, fbuf_cap = 524288, tbuf_cap = 131072, ebuf_cap = 262144, dyn_cap = 1048576, seg_cap = 512;
  std::vector<coax_t_EGN_Note> notes;
  std::vector<uint8_t> nbuf, nproto_buf, fns_buf, fbuf, tbuf, ebuf, dyn_buf;
  std::vector<coax_string> out_segs;
  int64_t dummy_i64 = 0, nsegs = -1;
  for (int attempt = 0; attempt < 8; attempt++) {
    notes.resize(note_cap); nbuf.resize(nbuf_cap); nproto_buf.resize(nproto_cap);
    fns_buf.resize(fns_cap); fbuf.resize(fbuf_cap); tbuf.resize(tbuf_cap);
    ebuf.resize(ebuf_cap); dyn_buf.resize(dyn_cap); out_segs.resize(seg_cap);
    const coax_rv_s64 fp_rv = {file_procs.empty() ? &dummy_i64 : file_procs.data(), (int64_t)file_procs.size()};
    const coax_rv_s64 sl_rv = {shared_list.empty() ? &dummy_i64 : shared_list.data(), (int64_t)shared_list.size()};
    const coax_string sp = {file->src->path.data(), (int64_t)file->src->path.size()};
    auto fn = metal ? EMC_emit_metal_compute : ECU_emit_cuda;
    nsegs = fn(
        file_ag_types(file), file_ag_nodes(file), fp_rv, sp,
        (int64_t)opts.optimization, opts.wrapping, opts.notes,
        {warp_kind.data(), (int64_t)warp_kind.size()}, {warp_val.data(), (int64_t)warp_val.size()},
        {shared_off.data(), (int64_t)shared_off.size()}, {shared_len.data(), (int64_t)shared_len.size()}, sl_rv,
        {elide_flags.data(), (int64_t)elide_flags.size()},
        {reinterpret_cast<bool *>(seen_scratch.data()), (int64_t)seen_scratch.size()},
        {res_kind.data(), (int64_t)res_kind.size()}, {res_target.data(), (int64_t)res_target.size()},
        {callee_pidx.data(), (int64_t)callee_pidx.size()}, {node_iv.data(), (int64_t)node_iv.size()},
        {nflags.data(), (int64_t)nflags.size()}, {procs_out.data(), (int64_t)procs_out.size()},
        {nprocs_out.data(), 1}, {pre_note_end.data(), 1}, {proc_note_end.data(), (int64_t)proc_note_end.size()},
        {ro_masks.data(), (int64_t)ro_masks.size()},
        {reinterpret_cast<bool *>(has_narrow.data()), (int64_t)has_narrow.size()},
        {narrow_guards.data(), (int64_t)narrow_guards.size()},
        {type_scratch.data(), (int64_t)type_scratch.size()},
        {notes.data(), (int64_t)notes.size()}, {nbuf.data(), (int64_t)nbuf.size()}, {nst.data(), 1},
        {nproto_buf.data(), (int64_t)nproto_buf.size()}, {fns_buf.data(), (int64_t)fns_buf.size()},
        {fbuf.data(), (int64_t)fbuf.size()}, {tbuf.data(), (int64_t)tbuf.size()},
        {ebuf.data(), (int64_t)ebuf.size()}, {dyn_buf.data(), (int64_t)dyn_buf.size()},
        {out_segs.data(), (int64_t)out_segs.size()});
    if (nsegs >= 0) break;
    note_cap *= 2; nbuf_cap *= 2; nproto_cap *= 2; fns_cap *= 2;
    fbuf_cap *= 2; tbuf_cap *= 2; ebuf_cap *= 2; dyn_cap *= 2; seg_cap *= 2;
  }
  if (nsegs < 0) { fputs("coax: internal error: GPU emitter buffer overflow\n", stderr); abort(); }
  if (opts.notes && file->src) {
    auto emit_note_range = [&](int64_t lo, int64_t hi) {
      for (int64_t ni = lo; ni < hi && ni < nst[0].count; ni++) {
        const coax_t_EGN_Note &n = notes[(size_t)ni];
        emit_opt_note(file->src, Loc{(int32_t)n.loc.line, (int32_t)n.loc.column, (int32_t)n.loc.offset},
                      std::string(n.code.data, (size_t)n.code.count).c_str(),
                      std::string(n.category.data, (size_t)n.category.count).c_str(),
                      std::string(n.proc_name.data, (size_t)n.proc_name.count),
                      std::string(reinterpret_cast<const char *>(nbuf.data()) + n.msg_off, (size_t)n.msg_len));
      }
    };
    emit_note_range(0, pre_note_end[0]);
    int64_t prev_end = pre_note_end[0];
    for (int64_t pi = 0; pi < nprocs_out[0]; pi++) {
      const ProcDecl *p = static_cast<const ProcDecl *>(file_ag_object(file, procs_out[(size_t)pi]));
      if (p && file->trap_elide && !p->check_unit && !file->trap_elide->codegen_disabled) {
        auto sit = file->trap_elide->summaries.find(p);
        if (sit != file->trap_elide->summaries.end()) {
          const ProcTrapSummary &ts = sit->second;
          if (ts.elided_count > 0) {
            emit_opt_note(file->src, p->loc, "N0501", "trap-elided", to_std(p->name),
                          "statically proved and elided " + std::to_string(ts.elided_count) + " runtime trap check(s)");
          }
          for (const TrapRetainedSite &rs : ts.retained) {
            if (ts.elided_count > 0 || rs.in_hot_context) {
              emit_opt_note(file->src, rs.loc, "N0502", "trap-retained", to_std(p->name),
                            "retained " + rs.kind + ": prove " + rs.condition + " to elide");
            }
          }
        }
      }
      emit_note_range(prev_end, proc_note_end[(size_t)pi]);
      prev_end = proc_note_end[(size_t)pi];
    }
  }
  size_t total_bytes = 0;
  for (int64_t i = 0; i < nsegs; i++) total_bytes += (size_t)out_segs[(size_t)i].count;
  std::string out;
  out.reserve(total_bytes);
  for (int64_t i = 0; i < nsegs; i++) {
    if (out_segs[(size_t)i].count > 0)
      out.append(out_segs[(size_t)i].data, (size_t)out_segs[(size_t)i].count);
  }
  return out;
}
#endif

// The generic instances the program's own procedures call, directly or
// through other instances. An instance that only a check creates (a library
// check over int, or a test of the root's own) is never called by emitted code,
// so the C leaves it out (ax-library-check-cache).
static std::set<const ProcDecl *> called_instances(const File *file) {
  std::set<const ProcDecl *> reached;
  std::vector<const ProcDecl *> work;
  auto visit = [&](const ProcDecl *p) {
    if (p && p->origin && reached.insert(p).second) work.push_back(p);
  };
  std::function<void(const Expr *)> expr = [&](const Expr *e) {
    if (!e) return;
    visit(e->proc);
    visit(e->mutation_proc);
    expr(e->lhs); expr(e->rhs); expr(e->third);
    for (const Expr *a : e->args) expr(a);
    for (const FieldInit &f : e->fields) expr(f.value);
  };
  std::function<void(const Stmt *)> stmt = [&](const Stmt *st) {
    if (!st) return;
    expr(st->expr); expr(st->expr2); expr(st->target);
    for (const Expr *dec : st->decreases) expr(dec);
    for (const ContractClause &inv : st->invariants) expr(inv.expr);
    for (const Stmt *c : st->body) stmt(c);
    stmt(st->then_); stmt(st->else_);
    for(const SwitchCase *arm:st->cases)stmt(arm->body);
  };
  for (const StructDecl *sd : file->structs)
    for (const ContractClause &inv : sd->invariants) expr(inv.expr);
  for (const ProcDecl *p : file->procs) if (!p->origin && !p->check_unit) {
    for (const ContractClause &c : p->contracts) expr(c.expr);
    for (const Expr *dec : p->decreases) expr(dec);
    stmt(p->body);
  }
  while (!work.empty()) {
    const ProcDecl *p = work.back();
    work.pop_back();
    for (const ContractClause &c : p->contracts) expr(c.expr);
    for (const Expr *dec : p->decreases) expr(dec);
    stmt(p->body);
  }
  return reached;
}

// Product dead-code pruning: when an executable has main/#export_c, or a
// --library entry unit defines #export_c, emit only procedures transitively
// reachable from those public roots (and host/local struct default initializers).
// Standalone --library units without an entry-unit #export_c keep all non-check
// procedures so direct C test harnesses that #include them keep working.
static std::unordered_set<const ProcDecl *> reachable_procs(const File *file, const EmitOptions &opts, bool *active) {
  *active = false;
  if (opts.metal || !file->src || file->src->units.size() < 2) return {};
  std::unordered_set<const ProcDecl *> reached;
  std::vector<const ProcDecl *> work;
  auto visit_proc = [&](const ProcDecl *p) {
    if (p && !p->check_unit && reached.insert(p).second) work.push_back(p);
  };
  const bool has_u0 = file->src && !file->src->units.empty();
  const int32_t u0_begin = has_u0 ? file->src->units[0]->begin : 0;
  const int32_t u0_end = has_u0 ? file->src->units[0]->end : 0;
  bool unit0_has_export = false;
  for (const ProcDecl *p : file->procs) {
    if (p->check_unit) continue;
    if (!opts.library && str_eq(p->name, "main")) visit_proc(p);
    if (p->export_c || p->bpf_sec.count != 0) {
      visit_proc(p);
      if (has_u0 && p->loc.offset >= u0_begin && p->loc.offset <= u0_end) unit0_has_export = true;
    }
  }
  *active = opts.library ? unit0_has_export : !work.empty();
  if (!*active) return {};

  std::unordered_set<const TypeInfo *> seen_types;
  std::function<void(const Expr *)> visit_expr;
  std::function<void(Type)> visit_type = [&](Type t) {
    if (!t || !seen_types.insert(t).second) return;
    if (t->kind == TypeKind::array || t->kind == TypeKind::view) { visit_type(t->elem); return; }
    if (t->kind == TypeKind::struct_ && t->struct_decl) {
      for (const Field &f : t->struct_decl->fields) {
        if (f.init) visit_expr(f.init);
        visit_type(f.type);
      }
      for (const ContractClause &inv : t->struct_decl->invariants) visit_expr(inv.expr);
      return;
    }
    if (is_sum(t)) for (int32_t i = 0; i < sum_count(t); i++) visit_type(sum_payload(t, i));
  };
  visit_expr = [&](const Expr *e) {
    if (!e) return;
    visit_proc(e->proc);
    visit_proc(e->mutation_proc);
    visit_type(e->type);
    if (e->kind == ExprKind::ident && e->constant && !e->ct && e->constant->expr) visit_expr(e->constant->expr);
    visit_expr(e->lhs); visit_expr(e->rhs); visit_expr(e->third);
    for (const Expr *a : e->args) visit_expr(a);
    for (const FieldInit &f : e->fields) visit_expr(f.value);
  };
  std::function<void(const Stmt *)> visit_stmt = [&](const Stmt *st) {
    if (!st) return;
    visit_type(st->type);
    visit_expr(st->expr); visit_expr(st->expr2); visit_expr(st->target);
    for (const Expr *dec : st->decreases) visit_expr(dec);
    for (const ContractClause &inv : st->invariants) visit_expr(inv.expr);
    for (const Stmt *c : st->body) visit_stmt(c);
    visit_stmt(st->then_); visit_stmt(st->else_);
    for (const SwitchCase *arm : st->cases) { visit_expr(arm->enum_pattern); visit_stmt(arm->body); }
  };
  if (opts.library) {
    for (Type ht : header_types(file).done) if (host_default(ht)) visit_type(ht);
  }
  while (!work.empty()) {
    const ProcDecl *p = work.back();
    work.pop_back();
    visit_type(p->ret);
    for (const Param &prm : p->params) visit_type(prm.type);
    for (const ContractClause &c : p->contracts) visit_expr(c.expr);
    for (const Expr *dec : p->decreases) visit_expr(dec);
    if (p->body) visit_stmt(p->body);
  }
  return reached;
}

// #inline (spec section 7.1). A procedure with the note has one body that the
// C compiler copies into each caller; a generic procedure's instances carry
// their template's note (check.cpp). main has no caller here, and a body that
// reaches itself can't be copied into itself: each is E0210.
bool inline_notes(File *file) {
  bool any = false;
  for (const ProcDecl *p : file->procs) any = any || p->inline_c;
  if (!any) return true;
  // The procedures a body calls, and through them every procedure it reaches.
  std::vector<const ProcDecl *> seen;
  std::function<void(const ProcDecl *)> reach;
  std::function<void(const Expr *)> expr = [&](const Expr *e) {
    if (!e) return;
    if (e->proc) reach(e->proc);
    expr(e->lhs); expr(e->rhs); expr(e->third);
    for (const Expr *a : e->args) expr(a);
    for (const FieldInit &f : e->fields) expr(f.value);
  };
  std::function<void(const Stmt *)> stmt = [&](const Stmt *st) {
    if (!st) return;
    expr(st->expr); expr(st->expr2); expr(st->target);
    for (const ContractClause &inv : st->invariants) expr(inv.expr);
    for (const Stmt *c : st->body) stmt(c);
    stmt(st->then_); stmt(st->else_);
    for (const SwitchCase *arm : st->cases) stmt(arm->body);
  };
  reach = [&](const ProcDecl *p) {
    for (const ProcDecl *q : seen) if (q == p) return;
    seen.push_back(p);
    for (const ContractClause &c : p->contracts) expr(c.expr);
    stmt(p->body);
  };
  bool ok = true;
  for (const ProcDecl *p : file->procs) {
    if (!p->inline_c) continue;
    std::string why;
    if (str_eq(p->name, "main")) why = "main";
    else {
      seen.clear();
      for (const ContractClause &c : p->contracts) expr(c.expr);
      stmt(p->body);
      for (const ProcDecl *q : seen) if (q == p) why = "a procedure that calls itself, directly or through others";
    }
    if (why.empty()) continue;
    error_at(file->src, p->loc, "E0210", "#inline is not supported on " + why,
             "remove #inline from '" + to_std(p->name) + "'; the C compiler still inlines small procedures on its own");
    ok = false;
  }
  return ok;
}

// Check code and E0616. A check unit (one the entry reaches only through
// `#load "FILE" #test;`) is checked with the program and never emitted. A
// procedure that calls one of its procedures, directly or through others, is
// check code too (a check's helper that happens to sit in a product unit), so
// it is marked like them and left out with them: what is emitted then calls
// none of it. Only main and an #export_c procedure must be emitted, so one of
// those reaching a check unit is the error.
bool check_unit_calls(File *file) {
  bool any = false;
  for (const auto &unit : file->src->units) any = any || unit->check_unit;
  if (!any) return true;
  // Each procedure's calls, once.
  struct Call { const ProcDecl *callee; const Expr *at; };
  std::map<const ProcDecl *, std::vector<Call>> calls;
  std::vector<Call> *into = nullptr;
  std::function<void(const Expr *)> expr = [&](const Expr *e) {
    if (!e) return;
    if (e->proc) into->push_back({e->proc, e});
    if (e->mutation_proc) into->push_back({e->mutation_proc, e});
    expr(e->lhs); expr(e->rhs); expr(e->third);
    for (const Expr *a : e->args) expr(a);
    for (const FieldInit &f : e->fields) expr(f.value);
  };
  std::function<void(const Stmt *)> stmt = [&](const Stmt *st) {
    if (!st) return;
    expr(st->expr); expr(st->expr2); expr(st->target);
    for (const Expr *dec : st->decreases) expr(dec);
    for (const ContractClause &inv : st->invariants) expr(inv.expr);
    for (const Stmt *c : st->body) stmt(c);
    stmt(st->then_); stmt(st->else_);
    for(const SwitchCase *arm:st->cases)stmt(arm->body);
  };
  for (ProcDecl *p : file->procs) {
    if (p->check_unit || p->foreign) continue;
    into = &calls[p];
    for (const ContractClause &c : p->contracts) expr(c.expr);
    for (const Expr *dec : p->decreases) expr(dec);
    stmt(p->body);
  }
  // To a fixed point: a caller of check code is check code. why: the call that made it so.
  std::map<const ProcDecl *, Call> why;
  for (bool changed = true; changed;) {
    changed = false;
    for (ProcDecl *p : file->procs) {
      if (p->check_unit || p->foreign) continue;
      for (const Call &c : calls[p]) {
        if (!c.callee->check_unit) continue;
        p->check_unit = true;
        why[p] = c;
        changed = true;
        break;
      }
    }
  }
  bool ok = true;
  for (const ProcDecl *p : file->procs) {
    auto found = why.find(p);
    if (found == why.end() || !(p->export_c || str_eq(p->name, "main"))) continue;
    // Follow the calls down to the check unit's own procedure.
    const ProcDecl *last = found->second.callee;
    for (auto next = why.find(last); next != why.end(); next = why.find(last)) last = next->second.callee;
    const ProcDecl *first = found->second.callee;
    const std::string name = [](const ProcDecl *d) { return "'" + to_std((d->origin ? d->origin : d)->name) + "'"; }(first);
    const std::string end = "'" + to_std((last->origin ? last->origin : last)->name) + "'";
    error_at(file->src, found->second.at->loc, "E0616",
             "'" + to_std(p->name) + "' is emitted and calls " + name + (first == last ? "" : ", which reaches " + end) +
                 ", which a check load (#load ... #test;) brought in",
             "a check unit's procedures are for #test and #forall; move " + end + " into a unit loaded without #test");
    ok = false;
  }
  return ok;
}

size_t g_instance_c_bytes = 0;

// --split N (#12938): a --library unit's C as up to N translation units and
// a shared one, so a build compiles again only the units whose C changed (a
// gameplay edit to Everglade's carrier changed all 9 MB of one unit). There is
// one unit per 512 KiB of procedures' C (--split-unit BYTES), at most N; a
// unit under 2 MiB (four units' worth) is emitted whole. The output is one stream: a prelude every unit
// begins with (the runtime, the types, the view helpers and every procedure's
// prototype), then each unit's part after a line "/* coax-unit ID */"
// (coax/web/wasm.sh writes each part, after the prelude, to a file of its
// own). Procedures are grouped into runs of neighbours in one source file, a
// run ending after a procedure whose name's hash is 0 mod 8, so an edit moves
// no other procedure between runs; a run's unit is the hash of its file and
// first procedure's name, mod the unit count. A generic instance goes with the
// generic's file and name. Each unit names its own compile-time values
// (coax_k0...). The shared unit holds the init, show and host-default
// helpers. Procedures the program alone calls lose static: they are called
// across units (a release's link-time optimization, which sees every unit,
// internalizes them again).
static uint64_t split_hash(const std::string &text) {
  uint64_t h = 1469598103934665603ULL;  // FNV-1a
  for (unsigned char c : text) { h ^= c; h *= 1099511628211ULL; }
  return h;
}

// The bytes of the procedures' C, as a split emits them (no cost is recorded
// and no expression is numbered: the C that follows is emitted afresh).
static size_t split_function_bytes(const File *file, const EmitOptions &opts, const std::set<const ProcDecl *> &called,
                                   bool prune_active, const std::unordered_set<const ProcDecl *> &reached) {
  Emitter em{file, opts};
  em.split = true;
  std::map<const Expr *, int32_t> ids;
  std::vector<const Expr *> values;
  em.unit_ct_ids = &ids; em.unit_ct_values = &values;
  size_t bytes = 0;
  for (const ProcDecl *p : file->procs)
    if (!p->check_unit && (prune_active ? reached.count(p) != 0 : (!p->origin || called.count(p)))) bytes += em.function(p).size();
  return bytes;
}

static std::string emit_c_split(const File *file, const EmitOptions &opts, uint64_t units) {
  Emitter em{file, opts};
  em.split = true;
  g_instance_c_bytes = 0;
  TimedLaps laps;
  bool prune_active = false;
  const std::unordered_set<const ProcDecl *> reached = reachable_procs(file, opts, &prune_active);
  const std::set<const ProcDecl *> called = prune_active ? std::set<const ProcDecl *>{} : called_instances(file);
  laps.lap("emit.instances");
  auto emitted = [&](const ProcDecl *p) { return !p->check_unit && (prune_active ? reached.count(p) != 0 : (!p->origin || called.count(p))); };
  // Each procedure's unit: runs of a source file's own procedures, then instances.
  std::map<const ProcDecl *, uint64_t> unit_of;
  std::string run_key, last_path;
  bool cut = true;
  for (const ProcDecl *p : file->procs) {
    if (p->origin) continue;
    std::string path = source_point(file->src, p->loc).path, name = to_std(p->name);
    if (cut || path != last_path) run_key = path + "\n" + name;
    unit_of[p] = split_hash(run_key) % units;
    last_path = path;
    cut = split_hash(name) % 8 == 0;
  }
  for (const ProcDecl *p : file->procs) {
    if (!p->origin) continue;
    unit_of[p] = split_hash(source_point(file->src, p->origin->loc).path + "\n" + to_std(p->origin->name) + "\ninstance") % units;
  }
  struct Part { std::map<const Expr *, int32_t> ids; std::vector<const Expr *> values; std::string text; };
  std::vector<Part> parts(units + 1);  // parts[units]: the shared unit
  auto into = [&](Part &part) { em.unit_ct_ids = &part.ids; em.unit_ct_values = &part.values; };
  std::string functions;  // all of them, for the show helpers' reachability
  for (const ProcDecl *p : file->procs) {
    if (!emitted(p)) continue;
    const ProcDecl *o = p->origin ? p->origin : p;
    DeclCost *cost = g_decl_costs.at(file, o, "procedure", o->name, o->loc);
    Part &part = parts[unit_of.at(p)];
    into(part);
    std::string f;
    { DeclClock clock{cost ? &cost->emit_seconds : nullptr}; f = em.function(p); }
    if (cost) cost->c_bytes += f.size();
    if (p->origin) g_instance_c_bytes += f.size();
    part.text += f;
    functions += f;
  }
  laps.lap("emit.functions");
  Part &shared = parts[units];
  into(shared);
  std::vector<Type> all;
  collect_types(file, &all);
  std::string hosted = state_defaults(file, em);
  const std::string inv_uses = functions + hosted;
  std::string inv_protos, init_protos, show_protos;
  std::string invs = invariant_functions(file, em, &inv_protos, &all, &inv_uses);
  const std::string init_uses = invs + inv_uses;
  std::string inits = init_functions(file, em, &init_protos, &all, &init_uses, true);
  laps.lap("emit.inits");
  const std::string uses = inits + init_uses;
  std::string shows = opts.freestanding ? std::string() : show_functions(file, em, &uses, &show_protos, &all);
  laps.lap("emit.shows");
  em.unit_ct_ids = nullptr; em.unit_ct_values = nullptr;
  shared.text = "\n" + inits + shows + invs + "\n" + hosted;

  TypeWriter types;
  types.forward_structs(file);
  for (Type t : all) types.need(t);
  types.layout_asserts(file);
  laps.lap("emit.types");

  const std::string view_uses = uses + shows;
  std::string s = "/* Generated by coax0 from " + file->src->path + " (coax c --split " + std::to_string(units) + "). Do not edit: change the .coax file. */\n";
  s += "static const char *coax_source_path = \"" + escape_path(file->src->path) + "\";\n";
  s += source_runtime(file, false, opts.freestanding, opts.no_float);
  if (em.strict_math) s += strict_math_runtime(opts.freestanding);
  if (em.transactions) s += transaction_runtime();
  if (em.parallel_for_used) s += parallel_for_runtime(opts.freestanding);
  if (em.erasure) s += ZERO_RUNTIME;
  if (em.barrier) s += BARRIER_RUNTIME;
  if (em.inlined) s += INLINE_RUNTIME;
  if (em.wrapping) s += WRAP_RUNTIME;
  if (em.intops) s += INTOPS_RUNTIME;
  if (em.versioned) s += IV_RUNTIME;
  s += "#define COAX_LAYOUT(c, m) _Static_assert(c, m)\n";
  s += "\n/* Types */\n" + types.out;
  if (em.wide) s += WIDE_RUNTIME;
  s += view_helpers(&view_uses);
  if (em.transactions) s += transaction_captures(types.done);
  s += "\n" + init_protos + show_protos + inv_protos + "\n";
  for (const ProcDecl *p : file->procs) if (emitted(p)) {
    s += em.prototype(p) + ";\n";
    if (p->foreign && !opts.bpf && p->contracts.count > 0) s += em.foreign_contract_prototype(p) + ";\n";
    if (em.needs_decreases_helper(p)) s += em.decreases_check_prototype(p) + ";\n";
  }
  for (uint64_t u = 0; u <= units; u++) {
    Part &part = parts[u];
    if (part.text.empty() || part.text == "\n\n") continue;
    s += "/* coax-unit " + (u == units ? std::string("shared") : std::to_string(u)) + " */\n";
    if (!part.values.empty()) {
      s += "\n/* Values computed at compile time */\n";
      for (size_t i = 0; i < part.values.size(); i++) {
        const Expr *e = part.values[i];
        s += "static const " + c_type(e->type) + " coax_k" + std::to_string(i) + " = " + em.init_list(*e->ct) + ";\n";
      }
    }
    s += part.text;
  }
  laps.lap("emit.assemble");
  return s;
}

bool freestanding_admit(const File *file, const EmitOptions &opts) {
  bool ok = true;
  std::set<Type> seen_types;
  std::function<bool(Type)> has_float = [&](Type t) -> bool {
    if (!t) return false;
    if (t->physical) return has_float(t->physical);
    if (t->kind == TypeKind::floating || t->kind == TypeKind::untyped_float) return true;
    if (!seen_types.insert(t).second) return false;
    if (t->kind == TypeKind::array || t->kind == TypeKind::view || t->kind == TypeKind::optional) return has_float(t->elem);
    if (t->kind == TypeKind::result) return has_float(t->elem) || has_float(t->sum_error);
    if (t->kind == TypeKind::struct_ && t->struct_decl) {
      for (const Field &f : t->struct_decl->fields) if (has_float(f.type)) return true;
    }
    if (t->kind == TypeKind::union_ && t->union_decl) {
      for (const UnionVariant &v : t->union_decl->variants) if (has_float(v.type)) return true;
    }
    return false;
  };
  auto check_float_type = [&](Type t, Loc loc, const char *what) {
    if (!opts.no_float) return;
    seen_types.clear();
    if (has_float(t)) {
      error_at(file->src, loc, "E0708", std::string(what) + " uses floating-point type under --freestanding --no-float",
               "use integer/fixed-point types or omit --no-float");
      ok = false;
    }
  };
  std::function<void(const Expr *)> walk_expr = [&](const Expr *e) {
    if (!e) return;
    if (e->builtin_print) {
      error_at(file->src, e->loc, "E0708", "print(...) is not supported under --freestanding",
               "use a #foreign serial/console output procedure or omit --freestanding");
      ok = false;
    }
    if (opts.no_float) {
      bool is_float_op = e->kind == ExprKind::float_lit || e->intrinsic != Intrinsic::none ||
                         (e->byte_intrinsic >= ByteIntrinsic::f32_from_bits && e->byte_intrinsic <= ByteIntrinsic::f64_bits);
      if (!is_float_op) {
        seen_types.clear();
        is_float_op = has_float(e->type);
      }
      if (is_float_op) {
        error_at(file->src, e->loc, "E0708", "floating-point operation or literal is not supported under --freestanding --no-float",
                 "remove floating-point operations or omit --no-float");
        ok = false;
        return;
      }
    }
    walk_expr(e->lhs);
    walk_expr(e->rhs);
    walk_expr(e->third);
    for (const Expr *a : e->args) walk_expr(a);
    for (const FieldInit &fi : e->fields) walk_expr(fi.value);
  };
  std::function<void(const Stmt *)> walk_stmt = [&](const Stmt *s) {
    if (!s) return;
    if (s->kind == StmtKind::transaction_) {
      error_at(file->src, s->loc, "E0708", "#transaction is not supported under --freestanding",
               "remove #transaction or omit --freestanding");
      ok = false;
    }
    if (s->kind == StmtKind::var || s->kind == StmtKind::for_range || s->kind == StmtKind::for_each)
      check_float_type(s->type, s->loc, "variable");
    walk_expr(s->expr);
    walk_expr(s->expr2);
    walk_expr(s->target);
    for (const Stmt *c : s->body) walk_stmt(c);
    walk_stmt(s->then_);
    walk_stmt(s->else_);
    for (const SwitchCase *sc : s->cases) {
      if (sc->binding) check_float_type(sc->binding->type, sc->binding->loc, "switch binding");
      walk_expr(sc->enum_pattern);
      walk_stmt(sc->body);
    }
  };
  if (opts.no_float) {
    for (const StructDecl *d : file->structs) {
      const SourceUnit *u = source_unit_at(file->src, d->loc);
      if (u && u->check_unit) continue;
      for (const Field &f : d->fields) {
        check_float_type(f.type, f.loc, "struct field");
        walk_expr(f.init);
      }
    }
    for (const UnionDecl *d : file->unions) {
      const SourceUnit *u = source_unit_at(file->src, d->loc);
      if (u && u->check_unit) continue;
      for (const UnionVariant &v : d->variants) check_float_type(v.type, v.loc, "union variant");
    }
    for (const ConstDecl *c : file->constants) {
      const SourceUnit *u = source_unit_at(file->src, c->loc);
      if (u && u->check_unit) continue;
      check_float_type(c->type, c->loc, "constant");
    }
  }
  bool prune_active = false;
  const std::unordered_set<const ProcDecl *> reached = reachable_procs(file, opts, &prune_active);
  const std::set<const ProcDecl *> called = prune_active ? std::set<const ProcDecl *>{} : called_instances(file);
  for (const ProcDecl *p : file->procs) {
    if (p->check_unit) continue;
    if (prune_active ? reached.count(p) == 0 : (p->origin && !called.count(p))) continue;
    check_float_type(p->ret, p->loc, "procedure return");
    for (const Param &prm : p->params) check_float_type(prm.type, p->loc, "procedure parameter");
    for (const ContractClause &c : p->contracts) walk_expr(c.expr);
    walk_stmt(p->body);
  }
  return ok;
}

bool bpf_admit(const File *file, const EmitOptions &opts) {
  bool ok = true;
  std::set<Type> seen_types;
  std::function<bool(Type)> has_float = [&](Type t) -> bool {
    if (!t) return false;
    if (t->physical) return has_float(t->physical);
    if (t->kind == TypeKind::floating || t->kind == TypeKind::untyped_float) return true;
    if (!seen_types.insert(t).second) return false;
    if (t->kind == TypeKind::array || t->kind == TypeKind::view || t->kind == TypeKind::optional) return has_float(t->elem);
    if (t->kind == TypeKind::result) return has_float(t->elem) || has_float(t->sum_error);
    if (t->kind == TypeKind::struct_ && t->struct_decl) {
      for (const Field &f : t->struct_decl->fields) if (has_float(f.type)) return true;
    }
    if (t->kind == TypeKind::union_ && t->union_decl) {
      for (const UnionVariant &v : t->union_decl->variants) if (has_float(v.type)) return true;
    }
    return false;
  };
  std::function<bool(Type)> has_string = [&](Type t) -> bool {
    if (!t) return false;
    if (t->physical) return has_string(t->physical);
    if (t->kind == TypeKind::string_) return true;
    if (!seen_types.insert(t).second) return false;
    if (t->kind == TypeKind::array || t->kind == TypeKind::view || t->kind == TypeKind::optional) return has_string(t->elem);
    if (t->kind == TypeKind::result) return has_string(t->elem) || has_string(t->sum_error);
    if (t->kind == TypeKind::struct_ && t->struct_decl) {
      for (const Field &f : t->struct_decl->fields) if (has_string(f.type)) return true;
    }
    if (t->kind == TypeKind::union_ && t->union_decl) {
      for (const UnionVariant &v : t->union_decl->variants) if (has_string(v.type)) return true;
    }
    return false;
  };
  auto check_float_type = [&](Type t, Loc loc, const char *what) {
    seen_types.clear();
    if (has_float(t)) {
      error_at(file->src, loc, "E0708", std::string(what) + " uses floating-point type under --bpf",
               "use integer/fixed-point types in BPF programs");
      ok = false;
    }
  };
  auto check_string_type = [&](Type t, Loc loc, const char *what) {
    seen_types.clear();
    if (has_string(t)) {
      error_at(file->src, loc, "E0711", std::string(what) + " uses dynamic string type under --bpf",
               "use fixed-size byte arrays ([N] u8) or integers under --bpf");
      ok = false;
    }
  };
  std::function<bool(const Expr *, int64_t *)> bpf_const_int = [&](const Expr *e, int64_t *out) -> bool {
    if (!e) return false;
    if (e->kind == ExprKind::int_lit) {
      *out = e->negative ? -(int64_t)e->int_value : (int64_t)e->int_value;
      return true;
    }
    if (e->kind == ExprKind::ident && e->constant && e->constant->expr)
      return bpf_const_int(e->constant->expr, out);
    if (e->kind == ExprKind::field && e->field_index == -2 && e->lhs && e->lhs->type &&
        e->lhs->type->kind == TypeKind::array) {
      *out = e->lhs->type->length;
      return true;
    }
    if (e->kind == ExprKind::unary && e->op == Tok::minus) {
      int64_t v = 0;
      if (!bpf_const_int(e->lhs, &v) || v == INT64_MIN) return false;
      *out = -v;
      return true;
    }
    if (e->kind == ExprKind::cast && is_int(e->type)) return bpf_const_int(e->lhs, out);
    if (e->kind == ExprKind::binary) {
      int64_t a = 0, b = 0;
      if (!bpf_const_int(e->lhs, &a) || !bpf_const_int(e->rhs, &b)) return false;
      if (e->op == Tok::plus) { *out = a + b; return true; }
      if (e->op == Tok::minus) { *out = a - b; return true; }
      if (e->op == Tok::star) { *out = a * b; return true; }
      if (e->op == Tok::slash && b != 0 && !(a == INT64_MIN && b == -1)) { *out = a / b; return true; }
    }
    return false;
  };
  auto slot_bytes = [](Type t) -> int64_t {
    if (!t || t == &T_VOID) return 0;
    int64_t sz = t->size;
    if (sz < 8) sz = 8;
    return (sz + 7) & ~int64_t(7);
  };

  // 1. Reject floating-point declarations globally (mirrors --no-float / E0708).
  for (const StructDecl *d : file->structs) {
    const SourceUnit *u = source_unit_at(file->src, d->loc);
    if (u && u->check_unit) continue;
    for (const Field &f : d->fields) check_float_type(f.type, f.loc, "struct field");
  }
  for (const UnionDecl *d : file->unions) {
    const SourceUnit *u = source_unit_at(file->src, d->loc);
    if (u && u->check_unit) continue;
    for (const UnionVariant &v : d->variants) check_float_type(v.type, v.loc, "union variant");
  }
  for (const ConstDecl *c : file->constants) {
    const SourceUnit *u = source_unit_at(file->src, c->loc);
    if (u && u->check_unit) continue;
    check_float_type(c->type, c->loc, "constant");
  }

  bool prune_active = false;
  const std::unordered_set<const ProcDecl *> reached = reachable_procs(file, opts, &prune_active);
  const std::set<const ProcDecl *> called = prune_active ? std::set<const ProcDecl *>{} : called_instances(file);
  auto emitted = [&](const ProcDecl *p) {
    return !p->check_unit && (prune_active ? reached.count(p) != 0 : (!p->origin || called.count(p)));
  };

  std::vector<const ProcDecl *> active_procs;
  std::unordered_map<const ProcDecl *, std::vector<std::pair<const ProcDecl *, Loc>>> call_graph;
  std::unordered_map<const ProcDecl *, int64_t> own_stack;

  for (const ProcDecl *p : file->procs) {
    if (!emitted(p)) continue;
    active_procs.push_back(p);

    // 6a. Foreign declarations must be whitelisted #bpf_helper with effects within {foreign, reads, writes, traps}.
    if (p->foreign) {
      if (!p->bpf_helper) {
        error_at(file->src, p->loc, "E0713",
                 "#foreign procedure '" + to_std(p->name) + "' is not a whitelisted #bpf_helper under --bpf",
                 "annotate BPF helpers with #bpf_helper(ID) or #bpf_helper(\"kfunc\") and restrict effects");
        ok = false;
      } else {
        if (p->params.count > 5) {
          error_at(file->src, p->loc, "E0713",
                   "#bpf_helper '" + to_std(p->name) + "' takes more than 5 arguments (BPF ABI limit is 5)",
                   "reduce parameters to at most 5");
          ok = false;
        }
        if (!p->effect_present) {
          error_at(file->src, p->loc, "E0713",
                   "#bpf_helper '" + to_std(p->name) + "' requires #effects(...) within foreign, reads, writes, traps",
                   "write #effects(foreign, reads) or #effects(foreign, writes)");
          ok = false;
        } else {
          for (const EffectName &en : p->effect_names) {
            std::string nm = to_std(en.name);
            if (nm != "foreign" && nm != "reads" && nm != "writes" && nm != "traps" && nm != "computes") {
              error_at(file->src, en.loc, "E0713",
                       "effect '" + nm + "' on #bpf_helper '" + to_std(p->name) + "' is not allowed under --bpf",
                       "BPF helpers may declare only foreign, reads, writes and traps");
              ok = false;
            }
          }
        }
      }
      check_float_type(p->ret, p->loc, "BPF helper return");
      check_string_type(p->ret, p->loc, "BPF helper return");
      for (const Param &prm : p->params) {
        check_float_type(prm.type, prm.loc, "BPF helper parameter");
        check_string_type(prm.type, prm.loc, "BPF helper parameter");
      }
      continue;
    }

    // 6b. Non-foreign procedure effect bounds: only {computes, reads, writes, traps} (or #pure).
    if (p->effect_present) {
      for (const EffectName &en : p->effect_names) {
        std::string nm = to_std(en.name);
        if (nm == "allocates") {
          error_at(file->src, en.loc, "E0711",
                   "effect 'allocates' on procedure '" + to_std(p->name) + "' is not allowed under --bpf",
                   "remove dynamic allocation and restrict to #effects(reads, writes, traps)");
          ok = false;
        } else if (nm != "computes" && nm != "reads" && nm != "writes" && nm != "traps") {
          error_at(file->src, en.loc, "E0713",
                   "effect '" + nm + "' on procedure '" + to_std(p->name) + "' is not allowed under --bpf",
                   "BPF procedures may declare only #pure or #effects(reads, writes, traps)");
          ok = false;
        }
      }
    }
    if (p->bpf_sec.count != 0 && p->params.count > 5) {
      error_at(file->src, p->loc, "E0713",
               "#bpf_sec procedure '" + to_std(p->name) + "' takes more than 5 arguments (BPF ABI limit is 5)",
               "reduce parameters to at most 5");
      ok = false;
    }

    check_float_type(p->ret, p->loc, "procedure return");
    check_string_type(p->ret, p->loc, "procedure return");
    int64_t stack = 0;
    if (p->ret && p->ret != &T_VOID && p->ret->size > 8) stack += slot_bytes(p->ret);
    for (int32_t i = 0; i < p->params.count; i++) {
      const Param &prm = p->params[i];
      check_float_type(prm.type, prm.loc, "procedure parameter");
      check_string_type(prm.type, prm.loc, "procedure parameter");
      if (prm.type && (prm.type->size > 8 || i >= 5)) stack += slot_bytes(prm.type);
    }

    auto &edges = call_graph[p];
    std::function<void(const Expr *)> walk_expr = [&](const Expr *e) {
      if (!e) return;
      if (e->builtin_print) {
        error_at(file->src, e->loc, "E0711", "print(...) is not allowed under --bpf",
                 "remove print(...) or use a BPF ringbuf/trace helper");
        ok = false;
      }
      if (e->kind == ExprKind::float_lit || e->intrinsic != Intrinsic::none ||
          (e->byte_intrinsic >= ByteIntrinsic::f32_from_bits && e->byte_intrinsic <= ByteIntrinsic::f64_bits)) {
        error_at(file->src, e->loc, "E0708", "floating-point operation or literal is not allowed under --bpf",
                 "use integer/fixed-point arithmetic under --bpf");
        ok = false;
        return;
      }
      seen_types.clear();
      if (has_float(e->type)) {
        error_at(file->src, e->loc, "E0708", "floating-point expression is not allowed under --bpf",
                 "use integer/fixed-point arithmetic under --bpf");
        ok = false;
        return;
      }
      if (e->kind == ExprKind::string_lit) {
        error_at(file->src, e->loc, "E0711", "runtime string literal is not allowed under --bpf",
                 "use fixed-size byte arrays or integer codes under --bpf");
        ok = false;
      } else {
        check_string_type(e->type, e->loc, "expression");
      }
      if (e->kind == ExprKind::call && e->proc) {
        if (e->proc->foreign) {
          if (!e->proc->bpf_helper) {
            error_at(file->src, e->loc, "E0713",
                     "call to non-#bpf_helper foreign procedure '" + to_std(e->proc->name) + "' is not allowed under --bpf",
                     "only whitelisted #bpf_helper declarations may be called under --bpf");
            ok = false;
          }
        } else {
          edges.push_back({e->proc, e->loc});
        }
      }
      walk_expr(e->lhs);
      walk_expr(e->rhs);
      walk_expr(e->third);
      for (const Expr *a : e->args) walk_expr(a);
      for (const FieldInit &fi : e->fields) walk_expr(fi.value);
    };

    std::function<void(const Stmt *)> walk_stmt = [&](const Stmt *s) {
      if (!s) return;
      if (s->kind == StmtKind::transaction_) {
        error_at(file->src, s->loc, "E0711", "#transaction requires dynamic heap logging and is not allowed under --bpf",
                 "remove #transaction under --bpf");
        ok = false;
      }
      if (s->kind == StmtKind::while_) {
        error_at(file->src, s->loc, "E0710", "'while' loop has no static iteration bound under --bpf",
                 "use a statically bounded 'for i: 0..<N' loop or 'for x: fixed_array'");
        ok = false;
      }
      if (s->kind == StmtKind::for_range) {
        int64_t lo = 0, hi = 0;
        if (!bpf_const_int(s->expr, &lo) || !bpf_const_int(s->expr2, &hi)) {
          error_at(file->src, s->loc, "E0710", "'for' range loop bounds must be compile-time integer constants under --bpf",
                   "use constant bounds such as 'for i: 0..<64' or a fixed array's '.count'");
          ok = false;
        } else if (hi > lo && (hi - lo) > 65536) {
          error_at(file->src, s->loc, "E0710",
                   "'for' loop trip count (" + std::to_string(hi - lo) + ") exceeds the --bpf static loop bound (65536)",
                   "reduce the loop bound to at most 65536 iterations");
          ok = false;
        }
        stack += slot_bytes(s->type);
      }
      if (s->kind == StmtKind::for_each) {
        if (!s->expr || !s->expr->type || s->expr->type->kind != TypeKind::array) {
          error_at(file->src, s->loc, "E0710",
                   "'for' iteration over a runtime-sized view or string is unbounded under --bpf",
                   "iterate over a fixed-size '[N] T' array or use a constant-bounded 'for i: 0..<N' loop");
          ok = false;
        }
        stack += slot_bytes(s->type);
        if (s->name2.count) stack += 8;
      }
      if (s->kind == StmtKind::var) {
        if (s->uninit) {
          error_at(file->src, s->loc, "E0713", "uninitialized variable ('= ---') is unsafe and not allowed under --bpf",
                   "initialize the variable explicitly or use zero initialization");
          ok = false;
        }
        check_float_type(s->type, s->loc, "variable");
        check_string_type(s->type, s->loc, "variable");
        stack += slot_bytes(s->type);
      }
      if (s->kind == StmtKind::lease_) {
        check_float_type(s->type, s->loc, "lease view");
        check_string_type(s->type, s->loc, "lease view");
        stack += slot_bytes(s->type);
      }
      walk_expr(s->expr);
      walk_expr(s->expr2);
      walk_expr(s->target);
      for (const Stmt *c : s->body) walk_stmt(c);
      walk_stmt(s->then_);
      walk_stmt(s->else_);
      for (const SwitchCase *sc : s->cases) {
        if (sc->binding) {
          check_float_type(sc->binding->type, sc->binding->loc, "switch binding");
          check_string_type(sc->binding->type, sc->binding->loc, "switch binding");
          stack += slot_bytes(sc->binding->type);
        }
        walk_expr(sc->enum_pattern);
        walk_stmt(sc->body);
      }
    };

    for (const ContractClause &c : p->contracts) walk_expr(c.expr);
    walk_stmt(p->body);
    for (int32_t oi = 0; oi < p->old_count; ++oi) {
      (void)oi;
    }
    if (p->old_count > 0) {
      std::function<void(const Expr *)> old_stack = [&](const Expr *node) {
        if (!node) return;
        if (node->kind == ExprKind::old_) { stack += slot_bytes(node->type); return; }
        old_stack(node->lhs); old_stack(node->rhs); old_stack(node->third);
        for (const Expr *a : node->args) old_stack(a);
        for (const FieldInit &fi : node->fields) old_stack(fi.value);
      };
      for (const ContractClause &c : p->contracts) if (c.ensures) old_stack(c.expr);
    }
    own_stack[p] = stack;
    if (stack > 512) {
      error_at(file->src, p->loc, "E0712",
               "procedure '" + to_std(p->name) + "' requires " + std::to_string(stack) +
               " bytes of stack, exceeding the 512-byte BPF limit",
               "reduce local array/struct sizes or move state into BPF maps");
      ok = false;
    }
  }

  // 2. Recursion detection (direct and mutual call cycles -> E0709).
  std::unordered_map<const ProcDecl *, int> color;  // 0=unvisited, 1=visiting, 2=done
  bool has_cycle = false;
  std::function<void(const ProcDecl *)> dfs_cycle = [&](const ProcDecl *p) {
    color[p] = 1;
    auto it = call_graph.find(p);
    if (it != call_graph.end()) {
      for (const auto &[callee, loc] : it->second) {
        int c = color[callee];
        if (c == 1) {
          error_at(file->src, loc, "E0709",
                   "recursive call from '" + to_std(p->name) + "' to '" + to_std(callee->name) +
                   "' is not allowed under --bpf",
                   "replace recursion with a statically bounded 'for' loop");
          ok = false;
          has_cycle = true;
        } else if (c == 0) {
          dfs_cycle(callee);
        }
      }
    }
    color[p] = 2;
  };
  for (const ProcDecl *p : active_procs) {
    if (!p->foreign && color[p] == 0) dfs_cycle(p);
  }

  // 5b. Combined inlined stack frame check across the acyclic call graph (<= 512 B -> E0712).
  if (!has_cycle) {
    std::unordered_map<const ProcDecl *, int64_t> total_stack;
    std::function<int64_t(const ProcDecl *)> calc_total = [&](const ProcDecl *p) -> int64_t {
      auto it = total_stack.find(p);
      if (it != total_stack.end()) return it->second;
      int64_t best_callee = 0;
      auto cit = call_graph.find(p);
      if (cit != call_graph.end()) {
        for (const auto &[callee, loc] : cit->second) {
          (void)loc;
          best_callee = std::max(best_callee, calc_total(callee));
        }
      }
      int64_t tot = own_stack[p] + best_callee;
      total_stack[p] = tot;
      return tot;
    };
    for (const ProcDecl *p : active_procs) {
      if (p->foreign) continue;
      int64_t tot = calc_total(p);
      if (own_stack[p] <= 512 && tot > 512) {
        error_at(file->src, p->loc, "E0712",
                 "procedure '" + to_std(p->name) + "' requires " + std::to_string(tot) +
                 " bytes of stack including inlined callees, exceeding the 512-byte BPF limit",
                 "reduce local stack usage across '" + to_std(p->name) + "' and its helpers");
        ok = false;
      }
    }
  }

  return ok;
}

std::string emit_c(const File *file, const EmitOptions &opts) {
#ifndef COAX_BOOTSTRAP_IMPORTER
  if (opts.cuda) return emit_gpu_compute(file, opts, false);
  if (opts.metal_compute) return emit_gpu_compute(file, opts, true);
#endif
  if (opts.split > 0 && opts.library && !opts.metal) {
    // One part per 512 KiB of procedures' C (--split-unit), at most N; a unit
    // with less than four parts' worth is emitted whole, as without --split
    // (splitting a small unit only makes a release larger: Belt's 1.6 MB of C
    // in 16 parts linked 2% larger).
    bool prune_active = false;
    const std::unordered_set<const ProcDecl *> reached = reachable_procs(file, opts, &prune_active);
    const std::set<const ProcDecl *> called = prune_active ? std::set<const ProcDecl *>{} : called_instances(file);
    const uint64_t bytes = split_function_bytes(file, opts, called, prune_active, reached);
    if (bytes / opts.split_unit >= 4) return emit_c_split(file, opts, std::min<uint64_t>((uint64_t)opts.split, bytes / opts.split_unit));
  }
  Emitter em{file, opts};
  std::string functions;
  g_instance_c_bytes = 0;
  TimedLaps laps;  // --timings: emit.instances, emit.functions, emit.inits, emit.shows, emit.types, emit.values, emit.assemble
  bool prune_active = false;
  const std::unordered_set<const ProcDecl *> reached = reachable_procs(file, opts, &prune_active);
  const std::set<const ProcDecl *> called = prune_active ? std::set<const ProcDecl *>{} : called_instances(file);
  laps.lap("emit.instances");
  auto emitted = [&](const ProcDecl *p) { return !p->check_unit && (prune_active ? reached.count(p) != 0 : (!p->origin || called.count(p))); };
  for (const ProcDecl *p : file->procs) {
    if (!emitted(p)) continue;
    const ProcDecl *o = p->origin ? p->origin : p;
    DeclCost *cost = g_decl_costs.at(file, o, "procedure", o->name, o->loc);
    std::string f;
    { DeclClock clock{cost ? &cost->emit_seconds : nullptr}; f = em.function(p); }
    if (cost) cost->c_bytes += f.size();
    if (p->origin) g_instance_c_bytes += f.size();
    functions += f;
  }
  laps.lap("emit.functions");
  if (opts.metal) {
    // Scalar f32/bool functions only (the checker enforced it): no runtime.
    std::string s = "/* Generated by coax0 from " + file->src->path + ". Do not edit: change the .coax file. */\n";
    s += "#include <metal_stdlib>\nusing namespace metal;\n\n";
    for (const ProcDecl *p : file->procs) if (emitted(p)) {
    s += em.prototype(p) + ";\n";
    if (p->foreign && !opts.bpf && p->contracts.count > 0) s += em.foreign_contract_prototype(p) + ";\n";
  }
    s += functions;
    for (size_t at = 0; (at = s.find("_Bool", at)) != std::string::npos;) s.replace(at, 5, "bool");
    return s;
  }
  std::vector<Type> all;
  collect_types(file, &all);
  std::string hosted = (opts.library && !opts.bpf) ? state_defaults(file, em) : std::string();
  const std::string inv_uses = functions + hosted;
  std::string inv_protos;
  std::string invs = invariant_functions(file, em, &inv_protos, &all, &inv_uses);
  const std::string init_uses = invs + inv_uses;
  std::string inits = init_functions(file, em, nullptr, &all, &init_uses, opts.library && !opts.bpf);
  laps.lap("emit.inits");
  const std::string uses = inits + init_uses;
  std::string shows = opts.freestanding ? std::string() : show_functions(file, em, &uses, nullptr, &all);
  laps.lap("emit.shows");

  TypeWriter types;
  types.forward_structs(file);
  for (Type t : all) types.need(t);
  types.layout_asserts(file);
  laps.lap("emit.types");

  const std::string view_uses = uses + shows;
  std::string s = "/* Generated by coax0" + std::string(opts.bpf ? " (--bpf)" : (opts.lock_syscalls ? " (--lock-syscalls)" : "")) + " from " + file->src->path + ". Do not edit: change the .coax file. */\n";
  if ((opts.lock_syscalls || em.parallel_for_used) && !opts.bpf && !opts.freestanding) {
    s += "#if !defined(_POSIX_C_SOURCE)\n#define _POSIX_C_SOURCE 200809L\n#endif\n";
    s += "#if !defined(_GNU_SOURCE)\n#define _GNU_SOURCE 1\n#endif\n";
    s += "#if !defined(_DARWIN_C_SOURCE)\n#define _DARWIN_C_SOURCE 1\n#endif\n";
  }
  if (opts.bpf) {
    s += BPF_RUNTIME;
  } else {
    s += "static const char *coax_source_path = \"" + escape_path(file->src->path) + "\";\n";
    s += source_runtime(file, false, opts.freestanding, opts.no_float);
  }
  if (em.strict_math) s += strict_math_runtime(opts.freestanding);
  if (em.transactions) s += transaction_runtime();
  if (em.parallel_for_used) s += parallel_for_runtime(opts.freestanding);
  if (em.erasure) s += ZERO_RUNTIME;
  if (em.barrier) s += BARRIER_RUNTIME;
  if (em.inlined) s += INLINE_RUNTIME;
  if (em.wrapping) s += WRAP_RUNTIME;
  if (em.intops) s += INTOPS_RUNTIME;
  if (em.versioned) s += IV_RUNTIME;
  s += "#define COAX_LAYOUT(c, m) _Static_assert(c, m)\n";
  s += "\n/* Types */\n" + types.out;
  if (em.wide) s += WIDE_RUNTIME;
  s += view_helpers(&view_uses, opts.bpf);
  if (em.transactions) s += transaction_captures(types.done);
  if (!em.ct_values.empty()) {
    s += "\n/* Values computed at compile time */\n";
    for (size_t i = 0; i < em.ct_values.size(); i++) {
      const Expr *e = em.ct_values[i];
      s += "static const " + c_type(e->type) + " coax_k" + std::to_string(i) + " = " + em.init_list(*e->ct) + ";\n";
    }
  }
  laps.lap("emit.values");
  s += "\n" + inits + shows + inv_protos + "\n";
  for (const ProcDecl *p : file->procs) if (emitted(p)) {
    s += em.prototype(p) + ";\n";
    if (p->foreign && !opts.bpf && p->contracts.count > 0) s += em.foreign_contract_prototype(p) + ";\n";
    if (em.needs_decreases_helper(p)) s += em.decreases_check_prototype(p) + ";\n";
  }
  s += invs;
  s += functions;
  s += hosted;
  if (opts.bpf) {
    std::string lic = file->bpf_license.count ? to_std(file->bpf_license) : std::string("GPL");
    s += "\nchar _license[] SEC(\"license\") = \"" + escape_path(lic) + "\";\n";
  }
  bool has_main = false;
  for (const ProcDecl *p : file->procs) has_main = has_main || str_eq(p->name, "main");
  if (opts.lock_syscalls && !opts.bpf && !opts.freestanding) {
    std::string sb_stem = std::filesystem::path(file->src->path).stem().string();
    if (sb_stem.empty()) sb_stem = "program";
    s += "\n" + emit_c_sandbox_header(file, opts, sb_stem, compiler_executable_hash()) + "\n";
  }
  if (!opts.library && !opts.bpf && has_main) {
    if (opts.lock_syscalls && !opts.freestanding) {
      s += "\nint main(void) {\n  if (coax_sandbox_enter() != 0) coax_trap(\"coax_sandbox_enter kernel confinement failed\", 0);\n  coax_p_main();\n  return 0;\n}\n";
    } else {
      s += "\nint main(void) {\n  coax_p_main();\n  return 0;\n}\n";
    }
  }
  laps.lap("emit.assemble");
  return s;
}

static std::string native_check_table_v2(const File *file, Emitter &em, const NativeCheckCPlan &plan) {
  std::string s = "\n/* Explicit verification ABI2: immutable binding metadata and admitted word tuples. */\n"
      "typedef struct Coax_VerificationEnumValue_v2 { uint64_t bits; const char *label; int64_t label_count; } Coax_VerificationEnumValue_v2;\n"
      "typedef struct Coax_VerificationBinding_v2 {\n"
      "  const char *name; int64_t name_count; const char *type_name; int64_t type_name_count;\n"
      "  int64_t kind, width, is_signed, first; uint64_t count;\n"
      "  const Coax_VerificationEnumValue_v2 *values; int64_t value_count;\n"
      "} Coax_VerificationBinding_v2;\n"
      "typedef struct Coax_VerificationCheck_v2 {\n"
      "  int64_t declaration_index; const char *name; int64_t name_count;\n"
      "  const char *source; int64_t source_count; int64_t line, column;\n"
      "  int64_t kind; const Coax_VerificationBinding_v2 *bindings; int64_t binding_count;\n"
      "  uint64_t case_count; int64_t (*run_values)(const uint64_t *, int64_t);\n"
      "} Coax_VerificationCheck_v2;\n";
  for (size_t row = 0; row < plan.checks.size(); ++row) {
    const NativeCheckCEntry &entry = plan.checks[row];
    const ProcDecl *proc = entry.check->proc;
    std::string prefix = "coax_verification_v2_" + std::to_string(row);
    for (size_t binding = 0; binding < entry.domains.size(); ++binding) {
      const NativeCheckDomain &domain = entry.domains[binding];
      if (domain.values.empty()) continue;
      s += "static const Coax_VerificationEnumValue_v2 " + prefix + "_values_" + std::to_string(binding) + "[] = {\n";
      for (size_t member = 0; member < domain.values.size(); ++member)
        s += "  {UINT64_C(" + std::to_string(domain.values[member]) + "), " + c_string_text(domain.labels[member]) + ", " +
             std::to_string(domain.labels[member].count) + "},\n";
      s += "};\n";
    }
    if (!entry.domains.empty()) {
      s += "static const Coax_VerificationBinding_v2 " + prefix + "_bindings[] = {\n";
      for (size_t binding = 0; binding < entry.domains.size(); ++binding) {
        const NativeCheckDomain &domain = entry.domains[binding];
        const Param &param = proc->params[(int32_t)binding];
        Type base = domain.type->kind == TypeKind::enum_ ? domain.type->elem : domain.type;
        Str label{domain.type->name.data(), (int32_t)domain.type->name.size()};
        s += "  {" + c_string_text(param.name) + ", " + std::to_string(param.name.count) + ", " + c_string_text(label) + ", " +
             std::to_string(label.count) + ", " + std::to_string(domain.kind) + ", " +
             std::to_string(base->bits) + ", " + (base->is_signed ? "1" : "0") + ", " +
             int_text(&T_S64, (uint64_t)domain.first) + ", UINT64_C(" + std::to_string(domain.count) + "), " +
             (domain.values.empty() ? "NULL" : prefix + "_values_" + std::to_string(binding)) + ", " +
             std::to_string(domain.values.size()) + "},\n";
      }
      s += "};\n";
    }
    s += "static int64_t " + prefix + "_run(const uint64_t *values, int64_t count) {\n"
         "  if (count != " + std::to_string(proc->params.count) +
         (proc->params.count ? " || !values" : "") + ") return -1;\n";
    if (!proc->params.count) s += "  (void)values;\n";
    std::vector<std::string> arguments;
    for (int32_t i = 0; i < proc->params.count; ++i) {
      Type type = proc->params[i].type;
      Type base = type->kind == TypeKind::enum_ ? type->elem : type;
      std::string word = "values[" + std::to_string(i) + "]";
      if (base->is_signed) {
        std::string signed_word = "coax_signed_" + std::to_string(i);
        s += "  int64_t " + signed_word + "; memcpy(&" + signed_word + ", &" + word + ", sizeof(" + signed_word + "));\n";
        word = signed_word;
      }
      arguments.push_back("(" + c_type(type) + ")" + word);
    }
    s += "  " + em.proc_name(proc) + "(";
    for (size_t i = 0; i < arguments.size(); ++i) s += (i ? ", " : "") + arguments[i];
    s += ");\n  return 0;\n}\n";
  }
  s += "static const Coax_VerificationCheck_v2 coax_verification_table_v2[] = {\n";
  for (size_t row = 0; row < plan.checks.size(); ++row) {
    const NativeCheckCEntry &entry = plan.checks[row];
    const CheckDecl *check = entry.check;
    auto point = source_point(file->src, check->loc);
    Str path{point.path.data(), (int32_t)point.path.size()};
    s += "  {" + std::to_string(entry.declaration_index) + ", " + c_string_text(check->name) + ", " +
         std::to_string(check->name.count) + ", " + c_string_text(path) + ", " + std::to_string(path.count) + ", " +
         std::to_string(point.loc.line) + ", " + std::to_string(point.loc.col) + ", " + (check->forall ? "2" : "1") + ", " +
         (entry.domains.empty() ? "NULL" : "coax_verification_v2_" + std::to_string(row) + "_bindings") + ", " +
         std::to_string(entry.domains.size()) + ", UINT64_C(" + std::to_string(entry.case_count) + "), coax_verification_v2_" +
         std::to_string(row) + "_run},\n";
  }
  s += "};\nconst Coax_VerificationCheck_v2 *coax_verification_checks_v2(int64_t *count) {\n"
       "  if (count) *count = " + std::to_string(plan.checks.size()) + ";\n  return coax_verification_table_v2;\n}\n";
  return s;
}

std::string emit_native_checks_c_plan(const File *file, const EmitOptions &opts, const NativeCheckCPlan &plan) {
  Emitter em{file, opts};
  em.verification = true;
  // Every definition in this verification unit has a generated private name.
  // Authored export names and arbitrary check display names cannot collide
  // with the table ABI or inject identifiers into emitted C.
  for (size_t i = 0; i < plan.procedures.size(); ++i)
    em.verification_names.emplace(plan.procedures[i], "coax_verification_body_" + std::to_string(i));
  std::string functions;
  g_instance_c_bytes = 0;
  for (const ProcDecl *p : plan.procedures) {
    std::string function = em.function(p);
    if (p->origin) g_instance_c_bytes += function.size();
    functions += function;
  }
  std::vector<Type> all;
  collect_types(file, &all);
  std::string inv_protos;
  std::string invs = invariant_functions(file, em, &inv_protos, &all);
  std::string inits = init_functions(file, em, nullptr, &all);
  std::string shows = show_functions(file, em, nullptr, nullptr, &all);
  TypeWriter types;
  types.forward_structs(file);
  for (Type type : all) types.need(type);
  types.layout_asserts(file);

  std::string s = "/* Checked-AST verification bodies. Not product emission. */\n";
  s += "static const char *coax_source_path = \"" + escape_path(file->src->path) + "\";\n";
  s += source_runtime(file, true);
  if (em.strict_math) s += strict_math_runtime();
  if (em.transactions) s += transaction_runtime();
  if (em.parallel_for_used) s += parallel_for_runtime(opts.freestanding);
  if (em.erasure) s += ZERO_RUNTIME;
  if (em.barrier) s += BARRIER_RUNTIME;
  if (em.inlined) s += INLINE_RUNTIME;
  if (em.wrapping) s += WRAP_RUNTIME;
  if (em.intops) s += INTOPS_RUNTIME;
  s += "#define COAX_LAYOUT(c, m) _Static_assert(c, m)\n";
  s += "\n/* Types */\n" + types.out;
  if (em.wide) s += WIDE_RUNTIME;
  if (em.ref_of_verify) s += REF_OF_VERIFY_RUNTIME;
  s += view_helpers();
  if (em.transactions) s += transaction_captures(types.done);
  if (!em.ct_values.empty()) {
    s += "\n/* Values computed at compile time */\n";
    for (size_t i = 0; i < em.ct_values.size(); ++i) {
      const Expr *e = em.ct_values[i];
      s += "static const " + c_type(e->type) + " coax_k" + std::to_string(i) + " = " + em.init_list(*e->ct) + ";\n";
    }
  }
  s += "\n" + inits + shows + inv_protos + "\n";
  for (const ProcDecl *p : plan.procedures) {
    s += em.prototype(p) + ";\n";
    if (em.ref_of_wrapper_supported(p)) s += em.ref_of_verify_prototype(p) + ";\n";
    if (em.needs_decreases_helper(p)) s += em.decreases_check_prototype(p) + ";\n";
  }
  s += invs;
  s += functions;
  if (plan.verification_abi == 2) return s + native_check_table_v2(file, em, plan);
  s += "\n/* Verification-only ABI v1: display strings are byte spans, not C identifiers. */\n"
       "typedef struct Coax_VerificationCheck_v1 {\n"
       "  int64_t declaration_index;\n"
       "  const char *name; int64_t name_count;\n"
       "  const char *source; int64_t source_count;\n"
       "  int64_t line, column;\n"
       "  void (*run)(void);\n"
       "} Coax_VerificationCheck_v1;\n"
       "static const Coax_VerificationCheck_v1 coax_verification_table_v1[] = {\n";
  for (const NativeCheckCEntry &entry : plan.checks) {
    const CheckDecl *check = entry.check;
    auto point = source_point(file->src, check->loc);
    // Admitted filesystem paths fit Str's bounded count; the ABI fields are int64_t.
    Str path{point.path.data(), (int32_t)point.path.size()};
    s += "  {" + std::to_string(entry.declaration_index) + ", " + c_string_text(check->name) + ", " +
         std::to_string(check->name.count) + ", " + c_string_text(path) + ", " + std::to_string(path.count) + ", " +
         std::to_string(point.loc.line) + ", " + std::to_string(point.loc.col) + ", " + em.proc_name(check->proc) + "},\n";
  }
  s += "};\nconst Coax_VerificationCheck_v1 *coax_verification_checks_v1(int64_t *count) {\n"
       "  if (count) *count = " + std::to_string(plan.checks.size()) + ";\n"
       "  return coax_verification_table_v1;\n}\n";
  return s;
}

// A native check binary (#13122, coax/docs/native-checks.md): the program's
// procedures, its checks' bodies and a driver main. The driver runs the
// checks argv[1], argv[1]+argv[2], ... (argv[2] defaults to 1), each #forall over its cases in the evaluator's
// order, on a thread with a large stack, and writes one line per event to
// file descriptor 3: "B i" before check i, "E i cases procs..." after it
// passes (procs: the coverage ids it ran), "T case\tline\tpath\twhat" when
// it traps (the runtime then aborts) and "R what" when it refuses (output or
// a host effect: the evaluator decides that check). The parent restarts the
// driver after the check that stopped it.
//
// With mutants (#13582, coax/docs/native-mutants.md) the same binary holds
// every mutation site behind `coax_nm_mutant`, and counts ticks: one for each
// procedure entered and each loop iteration. Run as above it is the unmutated
// program, and it also writes "K i ticks" before a check's "E" line. Run as
// `checks m ID SCHEDULE [FIRST]` it is mutant ID: it runs the checks SCHEDULE
// names, one "ROW TICKS" line each (FIRST before the others), each with that
// many ticks to spend, and writes "B row" before each and "S" after the last.
// A check that stops it writes why first: "T ..." for a trap, "R what" for a
// refusal, "L" when the ticks ran out.
std::vector<std::string> emit_check_binary_c(const File *file, const EmitOptions &opts, const NativeCheckCPlan &plan, size_t parts,
                                             NativeMutantPlan *mutants) {
  Emitter em{file, opts};
  em.verification = true;
  em.check_binary = true;
  em.split = true;  // procedures and helpers are defined once, across the parts
  if (mutants) {
    em.mutants = mutants;
    mutants->emitted.assign(mutants->sites.size(), 0);
    for (size_t i = 0; i < mutants->sites.size(); ++i) {
      const NativeMutantSite &site = mutants->sites[i];
      if (site.kind == 1 && site.expr) em.mutant_exprs.emplace(site.expr, i);
      else if (site.stmt) em.mutant_stmts[site.stmt].push_back(i);
    }
  }
  for (size_t i = 0; i < plan.procedures.size(); ++i) {
    em.verification_names.emplace(plan.procedures[i], "coax_verification_body_" + std::to_string(i));
    em.coverage_ids.emplace(plan.procedures[i], i);
  }
  if (parts < 1) parts = 1;
  // Each procedure goes to the part with the fewest bytes so far, largest first.
  std::vector<std::string> bodies(plan.procedures.size());
  size_t total = 0;
  for (size_t i = 0; i < plan.procedures.size(); ++i) { bodies[i] = em.function(plan.procedures[i]); total += bodies[i].size(); }
  g_instance_c_bytes = 0;
  // Identify compact hot non-check procedures (#inline or called by heavy checks)
  // so native_compile can optimize just those small hot TUs at -O2 while keeping
  // Put hot procedures (#inline, procedures reachable from heavy/#forall checks,
  // and compact non-check procedures containing loops) into dedicated -O1
  // translation units for fast native execution, while keeping giant #test
  // bodies and cold procedures at -O0 for fast C compilation.
  std::vector<uint8_t> is_hot(plan.procedures.size(), 0);
  size_t hot_bytes_total = 0;
  if (!mutants && plan.procedures.size() > 0) {
    std::unordered_set<const ProcDecl *> check_procs;
    for (const auto &ce : plan.checks) if (ce.check && ce.check->proc) check_procs.insert(ce.check->proc);
    std::function<bool(const Stmt *)> has_loop = [&](const Stmt *s) -> bool {
      if (!s) return false;
      if (s->kind == StmtKind::for_range || s->kind == StmtKind::for_each || s->kind == StmtKind::while_) return true;
      for (const Stmt *c : s->body) if (has_loop(c)) return true;
      if (has_loop(s->then_) || has_loop(s->else_)) return true;
      for (const SwitchCase *arm : s->cases) if (has_loop(arm->body)) return true;
      return false;
    };
    std::unordered_set<const ProcDecl *> priority_hot;
    std::unordered_set<const void *> visited;
    std::function<void(const ProcDecl *)> walk_p;
    std::function<void(const Expr *)> walk_e = [&](const Expr *e) {
      if (!e || !visited.insert(e).second) return;
      if (e->proc) walk_p(e->proc);
      if (e->mutation_proc) walk_p(e->mutation_proc);
      walk_e(e->lhs); walk_e(e->rhs); walk_e(e->third);
      for (const Expr *a : e->args) walk_e(a);
      for (const FieldInit &f : e->fields) walk_e(f.value);
    };
    std::function<void(const Stmt *)> walk_s = [&](const Stmt *s) {
      if (!s) return;
      walk_e(s->expr); walk_e(s->expr2); walk_e(s->target);
      for (const ContractClause &inv : s->invariants) walk_e(inv.expr);
      for (const Stmt *c : s->body) walk_s(c);
      walk_s(s->then_); walk_s(s->else_);
      for (const SwitchCase *arm : s->cases) { walk_e(arm->enum_pattern); walk_s(arm->body); }
    };
    walk_p = [&](const ProcDecl *p) {
      if (!p || !visited.insert(p).second) return;
      priority_hot.insert(p);
      if (p->ref_of && p->ref_of->target) walk_p(p->ref_of->target);
      for (const ContractClause &c : p->contracts) walk_e(c.expr);
      if (p->body) walk_s(p->body);
    };
    for (const auto &ce : plan.checks) {
      if (!ce.check || !ce.check->proc) continue;
      if (ce.check->steps > 0 || ce.check->traversal > 0 || (ce.check->forall && ce.case_count >= 4))
        walk_p(ce.check->proc);
    }
    constexpr size_t HOT_CAP = 512 * 1024;
    // Pass 1: priority_hot + #inline (highest execution leverage first).
    for (size_t i = 0; i < plan.procedures.size(); ++i) {
      const ProcDecl *p = plan.procedures[i];
      const bool is_chk = check_procs.count(p) != 0;
      const size_t max_fn = is_chk ? 6144 : 32768;
      if ((p->inline_c || priority_hot.count(p)) && bodies[i].size() <= max_fn && hot_bytes_total + bodies[i].size() <= HOT_CAP) {
        is_hot[i] = 1;
        hot_bytes_total += bodies[i].size();
      }
    }
    // Pass 2: compact non-check procedures with loops (catches crypto/math/physics
    // helpers invoked by plain #test checks without #steps, while skipping huge
    // parser/checker state machines).
    for (size_t i = 0; i < plan.procedures.size(); ++i) {
      if (is_hot[i]) continue;
      const ProcDecl *p = plan.procedures[i];
      if (check_procs.count(p) != 0) {
        if (bodies[i].size() <= 3072 && p->body && has_loop(p->body) && hot_bytes_total + bodies[i].size() <= HOT_CAP) {
          is_hot[i] = 1;
          hot_bytes_total += bodies[i].size();
        }
        continue;
      }
      if (bodies[i].size() <= 14336 && p->body && has_loop(p->body) && hot_bytes_total + bodies[i].size() <= HOT_CAP) {
        is_hot[i] = 1;
        hot_bytes_total += bodies[i].size();
      }
    }
  }
  const size_t cold_total = total - hot_bytes_total;
  const size_t max_hot_parts = std::max<size_t>(1, std::min<size_t>(parts > 1 ? parts / 2 : 1, 8));
  const size_t hot_parts = hot_bytes_total == 0 ? 0 : std::min<size_t>(max_hot_parts, hot_bytes_total / (64 << 10) + 1);
  const size_t cold_parts = cold_total == 0 ? 0 : std::max<size_t>(1, std::min(parts > hot_parts ? parts - hot_parts : (size_t)1, cold_total / (128 << 10) + 1));
  std::vector<size_t> order(bodies.size());
  for (size_t i = 0; i < order.size(); ++i) order[i] = i;
  std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) { return bodies[a].size() > bodies[b].size(); });
  std::vector<std::string> hot_text(hot_parts), cold_text(cold_parts);
  std::vector<size_t> hot_bytes(hot_parts, 0), cold_bytes(cold_parts, 0);
  for (size_t i : order) {
    if (is_hot[i] && hot_parts > 0) {
      size_t at = (size_t)(std::min_element(hot_bytes.begin(), hot_bytes.end()) - hot_bytes.begin());
      hot_text[at] += bodies[i];
      hot_bytes[at] += bodies[i].size();
    } else if (cold_parts > 0) {
      size_t at = (size_t)(std::min_element(cold_bytes.begin(), cold_bytes.end()) - cold_bytes.begin());
      cold_text[at] += bodies[i];
      cold_bytes[at] += bodies[i].size();
    }
  }
  std::vector<Type> all;
  collect_types(file, &all);
  std::string all_functions;
  all_functions.reserve(total);
  for (const std::string &b : bodies) all_functions += b;
  std::string inv_protos, init_protos, show_protos;
  std::string invs = invariant_functions(file, em, &inv_protos, &all, &all_functions);
  const std::string init_uses = invs + all_functions;
  std::string inits = init_functions(file, em, &init_protos, &all, &init_uses, false);
  const std::string uses = inits + init_uses;
  std::string shows = show_functions(file, em, &uses, &show_protos, &all);
  std::string table = native_check_table_v2(file, em, plan);
  const std::string view_uses = uses + shows + table;
  TypeWriter types;
  types.forward_structs(file);
  for (Type type : all) types.need(type);
  const size_t types_before_asserts = types.out.size();
  types.layout_asserts(file);
  std::string layout_checks = types.out.substr(types_before_asserts);
  types.out.resize(types_before_asserts);

  std::string runtime = source_runtime(file, true);
  {  // one trap handler for every part, which the driver sets
    const std::string handler = "static Coax_VerificationTrapHandler_v1 coax_verification_trap_handler_v1;\n";
    size_t at = runtime.find(handler);
    if (at != std::string::npos) runtime.replace(at, handler.size(), "extern Coax_VerificationTrapHandler_v1 coax_verification_trap_handler_v1;\n");
    const std::string setter = "void coax_verification_set_trap_v1(Coax_VerificationTrapHandler_v1 handler) { coax_verification_trap_handler_v1 = handler; }\n";
    at = runtime.find(setter);
    if (at != std::string::npos) runtime.erase(at, setter.size());
  }
  std::string prelude = "/* A native check binary (coax native checks). Not product emission. */\n"
                        "#include <errno.h>\n#include <pthread.h>\n#include <stdatomic.h>\n#include <unistd.h>\n";
  if (mutants) prelude += "#include <sys/resource.h>\n";
  prelude += "static const char *coax_source_path = \"" + escape_path(file->src->path) + "\";\n";
  prelude += runtime;
  prelude += "extern unsigned char coax_nc_cov[" + std::to_string(plan.procedures.size() + 1) + "];\n"
       "extern unsigned char coax_nc_com[" + std::to_string(plan.procedures.size() + 1) + "];\n"
       "static void coax_nc_write(const char *at, size_t n) {\n"
       "  while (n) { ssize_t w = write(3, at, n); if (w < 0 && errno == EINTR) continue; if (w <= 0) _exit(97); at += w; n -= (size_t)w; }\n"
       "}\n"
       "static _Noreturn void coax_nc_refuse(const char *what) {\n"
       "  char line[256]; int n = snprintf(line, sizeof line, \"R %s\\n\", what);\n"
       "  coax_nc_write(line, (size_t)n); _exit(98);\n"
       "}\n";
  if (mutants)
    prelude += "extern int64_t coax_nm_mutant;\nextern uint64_t coax_nm_ticks, coax_nm_limit;\n"
               "static _Noreturn void coax_nm_over(void) { coax_nc_write(\"L\\n\", 2); _exit(96); }\n"
               "#define COAX_NM_TICK() do { if (++coax_nm_ticks > coax_nm_limit) coax_nm_over(); } while (0)\n";
  if (em.strict_math) prelude += strict_math_runtime();
  if (em.transactions) prelude += transaction_runtime();
  if (em.parallel_for_used) prelude += parallel_for_runtime();
  if (em.erasure) prelude += ZERO_RUNTIME;
  if (em.barrier) prelude += BARRIER_RUNTIME;
  if (em.inlined) prelude += INLINE_RUNTIME;
  if (em.wrapping) prelude += WRAP_RUNTIME;
  if (em.intops) prelude += INTOPS_RUNTIME;
  if (em.versioned) prelude += IV_RUNTIME;
  prelude += "#define COAX_LAYOUT(c, m) _Static_assert(c, m)\n";
  prelude += "\n/* Types */\n" + types.out;
  if (em.wide) prelude += WIDE_RUNTIME;
  if (em.ref_of_verify) prelude += REF_OF_VERIFY_RUNTIME;
  prelude += view_helpers(&view_uses);
  if (em.transactions) prelude += transaction_captures(types.done);
  std::string values;
  for (size_t i = 0; i < em.ct_values.size(); ++i) {
    const Expr *e = em.ct_values[i];
    prelude += "extern const " + c_type(e->type) + " coax_k" + std::to_string(i) + ";\n";
    values += "const " + c_type(e->type) + " coax_k" + std::to_string(i) + " = " + em.init_list(*e->ct) + ";\n";
  }
  prelude += "\n" + init_protos + show_protos + inv_protos + "\n";
  for (const ProcDecl *p : plan.procedures) {
    prelude += em.prototype(p) + ";\n";
    if (em.ref_of_wrapper_supported(p)) prelude += em.ref_of_verify_prototype(p) + ";\n";
    if (em.needs_decreases_helper(p)) prelude += em.decreases_check_prototype(p) + ";\n";
  }

  std::string shared_body = "\n" + layout_checks + "\nunsigned char coax_nc_cov[" + std::to_string(plan.procedures.size() + 1) + "];\n"
                       "unsigned char coax_nc_com[" + std::to_string(plan.procedures.size() + 1) + "];\n"
                       "Coax_VerificationTrapHandler_v1 coax_verification_trap_handler_v1;\n" +
                       (mutants ? "int64_t coax_nm_mutant;\nuint64_t coax_nm_ticks, coax_nm_limit = UINT64_MAX;\n" : "") + values + "\n" + inits + shows + invs + table;
  shared_body += "\n/* The driver. */\n"
       "static _Thread_local uint64_t coax_nc_case;\n"
       "static void coax_nc_trap(const char *what, int64_t what_count, const char *path, int64_t path_count, int64_t line) {\n"
       "  char text[8192]; int n = snprintf(text, sizeof text, \"T %llu\\t%lld\\t%.*s\\t%.*s\\n\", (unsigned long long)coax_nc_case, (long long)line,\n"
       "                                    (int)(path_count < 4000 ? path_count : 4000), path, (int)(what_count < 2000 ? what_count : 2000), what);\n"
       "  if (n > 0) coax_nc_write(text, (size_t)(n < (int)sizeof text ? n : (int)sizeof text - 1));\n"
       "}\n"
       "static int64_t coax_nc_start, coax_nc_step = 1, coax_nc_case_threads = 1;\n"
       + std::string(mutants ? "" :
       "typedef struct { const Coax_VerificationCheck_v2 *c; _Atomic uint64_t next; uint64_t chunk; } coax_nc_cases_job;\n"
       "static void *coax_nc_cases_run(void *arg) {\n"
       "  coax_nc_cases_job *job = (coax_nc_cases_job *)arg;\n"
       "  const Coax_VerificationCheck_v2 *c = job->c;\n"
       "  uint64_t words[64];\n"
       "  for (;;) {\n"
       "    uint64_t start = atomic_fetch_add_explicit(&job->next, job->chunk, memory_order_relaxed);\n"
       "    if (start >= c->case_count) break;\n"
       "    uint64_t end = start + job->chunk;\n"
       "    if (end > c->case_count) end = c->case_count;\n"
       "    for (uint64_t k = start; k < end; k++) {\n"
       "      coax_nc_case = k;\n"
       "      uint64_t rest = k;\n"
       "      for (int64_t b = c->binding_count; b-- > 0;) {\n"
       "        const Coax_VerificationBinding_v2 *d = &c->bindings[b];\n"
       "        uint64_t at = rest % d->count; rest /= d->count;\n"
       "        words[b] = d->values ? d->values[at].bits : (uint64_t)d->first + at;\n"
       "      }\n"
       "      if (c->run_values(words, c->binding_count) != 0) coax_nc_refuse(\"a binding mismatch\");\n"
       "    }\n"
       "  }\n"
       "  return 0;\n"
       "}\n") +
       "static void *coax_nc_main(void *unused) {\n"
       "  (void)unused;\n"
       "  int64_t count = 0;\n"
       "  const Coax_VerificationCheck_v2 *table = coax_verification_checks_v2(&count);\n"
       "  uint64_t words[64];\n"
       "  char text[64];\n"
       "  for (int64_t i = coax_nc_start; i < count; i += coax_nc_step) {\n"
       "    const Coax_VerificationCheck_v2 *c = &table[i];\n"
       "    int n = snprintf(text, sizeof text, \"B %lld\\n\", (long long)i); coax_nc_write(text, (size_t)n);\n"
       "    memset(coax_nc_cov, 0, sizeof coax_nc_cov);\n"
       "    memset(coax_nc_com, 0, sizeof coax_nc_com);\n"
       + std::string(mutants ? "    coax_nm_ticks = 0;\n" : "") +
       (mutants ?
       "    for (uint64_t k = 0; k < c->case_count; k++) {\n"
       "      coax_nc_case = k;\n"
       "      uint64_t rest = k;\n"
       "      for (int64_t b = c->binding_count; b-- > 0;) {\n"
       "        const Coax_VerificationBinding_v2 *d = &c->bindings[b];\n"
       "        uint64_t at = rest % d->count; rest /= d->count;\n"
       "        words[b] = d->values ? d->values[at].bits : (uint64_t)d->first + at;\n"
       "      }\n"
       "      if (c->run_values(words, c->binding_count) != 0) coax_nc_refuse(\"a binding mismatch\");\n"
       "    }\n"
       :
       "    if (coax_nc_case_threads > 1 && c->case_count >= 4) {\n"
       "      int64_t nt = coax_nc_case_threads;\n"
       "      if ((uint64_t)nt > c->case_count) nt = (int64_t)c->case_count;\n"
       "      if (nt > 16) nt = 16;\n"
       "      coax_nc_cases_job job;\n"
       "      job.c = c;\n"
       "      atomic_init(&job.next, 0);\n"
       "      job.chunk = c->case_count / ((uint64_t)nt * 4);\n"
       "      if (job.chunk < 1) job.chunk = 1;\n"
       "      pthread_t ts[16];\n"
       "      int64_t started = 0;\n"
       "      pthread_attr_t cattr; pthread_attr_init(&cattr);\n"
       "      pthread_attr_setstacksize(&cattr, (size_t)1 << 26);\n"
       "      for (int64_t t = 1; t < nt; t++) if (pthread_create(&ts[started], &cattr, coax_nc_cases_run, &job) == 0) started++;\n"
       "      pthread_attr_destroy(&cattr);\n"
       "      coax_nc_cases_run(&job);\n"
       "      for (int64_t t = 0; t < started; t++) pthread_join(ts[t], 0);\n"
       "    } else {\n"
       "      for (uint64_t k = 0; k < c->case_count; k++) {\n"
       "        coax_nc_case = k;\n"
       "        uint64_t rest = k;\n"
       "        for (int64_t b = c->binding_count; b-- > 0;) {\n"
       "          const Coax_VerificationBinding_v2 *d = &c->bindings[b];\n"
       "          uint64_t at = rest % d->count; rest /= d->count;\n"
       "          words[b] = d->values ? d->values[at].bits : (uint64_t)d->first + at;\n"
       "        }\n"
       "        if (c->run_values(words, c->binding_count) != 0) coax_nc_refuse(\"a binding mismatch\");\n"
       "      }\n"
       "    }\n") +
       std::string(mutants ? "    n = snprintf(text, sizeof text, \"K %lld %llu\\n\", (long long)i, (unsigned long long)coax_nm_ticks); coax_nc_write(text, (size_t)n);\n" : "") +
       "    n = snprintf(text, sizeof text, \"E %lld %llu\", (long long)i, (unsigned long long)c->case_count); coax_nc_write(text, (size_t)n);\n"
       "    for (size_t p = 0; p < sizeof coax_nc_cov; p++) if (coax_nc_cov[p]) { n = snprintf(text, sizeof text, \" %zu\", p); coax_nc_write(text, (size_t)n); }\n"
       "    coax_nc_write(\" |\", 2);\n"
       "    for (size_t p = 0; p < sizeof coax_nc_com; p++) if (coax_nc_com[p]) { n = snprintf(text, sizeof text, \" %zu\", p); coax_nc_write(text, (size_t)n); }\n"
       "    coax_nc_write(\"\\n\", 1);\n"
       "  }\n"
       "  return 0;\n"
       "}\n"
       + std::string(!mutants ? "" :
       "/* One mutant: the scheduled checks in order, each within its ticks. */\n"
       "static const char *coax_nm_schedule; static int64_t coax_nm_first = -1;\n"
       "static void coax_nm_trap(const char *what, int64_t what_count, const char *path, int64_t path_count, int64_t line) {\n"
       "  coax_nc_trap(what, what_count, path, path_count, line); _exit(94);\n"
       "}\n"
       "static void coax_nm_check(const Coax_VerificationCheck_v2 *table, int64_t count, int64_t row, uint64_t limit) {\n"
       "  uint64_t words[64]; char text[64];\n"
       "  if (row < 0 || row >= count) _exit(95);\n"
       "  const Coax_VerificationCheck_v2 *c = &table[row];\n"
       "  int n = snprintf(text, sizeof text, \"B %lld\\n\", (long long)row); coax_nc_write(text, (size_t)n);\n"
       "  coax_nm_ticks = 0; coax_nm_limit = limit;\n"
       "  for (uint64_t k = 0; k < c->case_count; k++) {\n"
       "    coax_nc_case = k;\n"
       "    uint64_t rest = k;\n"
       "    for (int64_t b = c->binding_count; b-- > 0;) {\n"
       "      const Coax_VerificationBinding_v2 *d = &c->bindings[b];\n"
       "      uint64_t at = rest % d->count; rest /= d->count;\n"
       "      words[b] = d->values ? d->values[at].bits : (uint64_t)d->first + at;\n"
       "    }\n"
       "    if (c->run_values(words, c->binding_count) != 0) coax_nc_refuse(\"a binding mismatch\");\n"
       "  }\n"
       "}\n"
       "static void *coax_nm_main(void *unused) {\n"
       "  (void)unused;\n"
       "  int64_t count = 0;\n"
       "  const Coax_VerificationCheck_v2 *table = coax_verification_checks_v2(&count);\n"
       "  FILE *schedule = fopen(coax_nm_schedule, \"r\");\n"
       "  if (!schedule) _exit(95);\n"
       "  long long row; unsigned long long limit;\n"
       "  if (coax_nm_first >= 0) {\n"
       "    while (fscanf(schedule, \"%lld %llu\", &row, &limit) == 2) if (row == coax_nm_first) { coax_nm_check(table, count, row, limit); break; }\n"
       "    rewind(schedule);\n"
       "  }\n"
       "  while (fscanf(schedule, \"%lld %llu\", &row, &limit) == 2) if (row != coax_nm_first) coax_nm_check(table, count, row, limit);\n"
       "  coax_nc_write(\"S\\n\", 2);\n"
       "  return 0;\n"
       "}\n") +
       "int main(int argc, char **argv) {\n"
       "  void *(*run)(void *) = coax_nc_main;\n"
       "  coax_verification_trap_handler_v1 = coax_nc_trap;\n"
       + std::string(!mutants ? "" :
       "  if (argc > 3 && strcmp(argv[1], \"m\") == 0) {\n"
       "    struct rlimit none = {0, 0}; setrlimit(RLIMIT_CORE, &none);\n"
       "    coax_nm_mutant = atoll(argv[2]); coax_nm_schedule = argv[3];\n"
       "    if (argc > 4) coax_nm_first = atoll(argv[4]);\n"
       "    coax_verification_trap_handler_v1 = coax_nm_trap;\n"
       "    run = coax_nm_main;\n"
       "  } else\n") +
       "  {\n"
       "  coax_nc_start = argc > 1 ? atoll(argv[1]) : 0;\n"
       "  if (argc > 2 && atoll(argv[2]) > 0) coax_nc_step = atoll(argv[2]);\n"
       "  if (argc > 3 && atoll(argv[3]) > 1) coax_nc_case_threads = atoll(argv[3]);\n"
       "  }\n"
       "  pthread_attr_t attr; pthread_attr_init(&attr);\n"
       "  pthread_attr_setstacksize(&attr, (size_t)1 << 30);\n"
       "  pthread_t thread;\n"
       "  if (pthread_create(&thread, &attr, run, 0) != 0) run(0);\n"
       "  else pthread_join(thread, 0);\n"
       "  return 0;\n"
       "}\n";
  size_t non_empty_parts = 0;
  for (const std::string &t : hot_text) if (!t.empty()) non_empty_parts++;
  for (const std::string &t : cold_text) if (!t.empty()) non_empty_parts++;
  std::vector<std::string> out;
  if (non_empty_parts >= 2) {
    out.push_back("/* COAX_PRELUDE_H */\n#ifndef COAX_CHECK_PRELUDE_H\n#define COAX_CHECK_PRELUDE_H\n" + prelude + "\n#endif\n");
    out.push_back("#include \"prelude.h\"\n" + shared_body);
    for (std::string &text : hot_text) if (!text.empty()) out.push_back("/* COAX_OPT_O2 */\n#include \"prelude.h\"\n" + text);
    for (std::string &text : cold_text) if (!text.empty()) out.push_back("#include \"prelude.h\"\n" + text);
  } else {
    out.push_back(prelude + shared_body);
    for (std::string &text : hot_text) if (!text.empty()) out.push_back("/* COAX_OPT_O2 */\n" + prelude + text);
    for (std::string &text : cold_text) if (!text.empty()) out.push_back(prelude + text);
  }
  return out;
}

std::string emit_header(const File *file) {
  // The types the exported procedures use, and everything they contain.
  TypeWriter types;
  types.header = true;
  for(const UnionDecl *d:file->unions)types.out+="typedef struct "+c_type(d->type)+" "+c_type(d->type)+";\n";
  for(Type t:all_composite_types())if(is_sum(t))types.out+="typedef struct "+c_type(t)+" "+c_type(t)+";\n";
  // Every type an exported or foreign procedure's signature reaches through
  // sum payloads, elements and fields, found once (#12925: searched again
  // for each struct, it took seconds for a large program).
  std::set<Type> reached;
  std::function<void(Type)> reach = [&](Type t) {
    if (!reached.insert(t).second) return;
    if(is_sum(t))for(int32_t i=0;i<sum_count(t);i++)reach(sum_payload(t,i));
    if (t->kind == TypeKind::array || t->kind == TypeKind::view) reach(t->elem);
    if (t->kind == TypeKind::struct_)
      for (const Field &f : t->struct_decl->fields) reach(f.type);
  };
  for (const ProcDecl *p : file->procs) {
    if ((!p->export_c && !p->foreign) || p->check_unit) continue;
    reach(p->ret);
    for (const Param &prm : p->params) reach(prm.type);
  }
  for (const StructDecl *d : file->structs)
    if (reached.count(d->type) && !d->type->physical) types.out += "typedef struct coax_" + tag(d->type) + " coax_" + tag(d->type) + ";\n";
  {
    TypeWriter used = header_types(file);
    types.out += used.out;
    types.done = std::move(used.done);
    types.done_ptrs = std::move(used.done_ptrs);
    types.done_tags = std::move(used.done_tags);
  }
  size_t definitions_end=types.out.size();types.sum_layout_asserts("COAX_ALIGNOF");
  std::string asserts=types.out.substr(definitions_end);types.out.resize(definitions_end);
  for (const StructDecl *d : file->structs) {
    if (d->type->physical || !types.seen(d->type)) continue;
    std::string c = c_type(d->type);
    asserts += "COAX_LAYOUT(sizeof(" + c + ") == " + std::to_string(d->type->size) + " && COAX_ALIGNOF(" + c +
               ") == " + std::to_string(d->type->align) + ", \"layout of " + to_std(d->name) + "\");\n";
    for (const Field &f : d->fields)
      asserts += "COAX_LAYOUT(offsetof(" + c + ", " + to_std(f.name) + ") == " + std::to_string(f.offset) +
                 ", \"offset of " + to_std(d->name) + "." + to_std(f.name) + "\");\n";
  }

  Emitter em{file, {}};
  std::string s = "/* Generated by coax0 from " + file->src->path + ". Do not edit: change the .coax file.\n"
                  "   Coax int is int64_t; a Coax string or view is a pointer and a count, not\n"
                  "   NUL-terminated; a failed check inside a call aborts the process. */\n";
  // Per-type guards permit repeated inclusion without hiding another entry
  // unit that happens to have the same basename. Compatible C prototypes and
  // forward typedefs may be repeated in C11 and C++.
  s += "#include <stddef.h>\n#include <stdint.h>\n\n";
  s += "#ifdef __cplusplus\n#define _Bool bool\n#define COAX_LAYOUT(c, m) static_assert(c, m)\n#define COAX_ALIGNOF alignof\nextern \"C\" {\n#else\n"
       "#define COAX_LAYOUT(c, m) _Static_assert(c, m)\n#define COAX_ALIGNOF _Alignof\n#endif\n\n";
  s += "#ifndef COAX_STRING_DEFINED\n#define COAX_STRING_DEFINED\ntypedef struct { const char *data; int64_t count; } coax_string;\n#endif\n\n";
  s += types.out + asserts + "\n";
  for (const ProcDecl *p : file->procs)
    if (p->export_c && !p->check_unit) s += em.prototype(p, true) + ";\n";
  for (Type t : types.done)
    if (host_default(t)) s += "void coax_default_" + tag(t) + "(" + c_type(t) + " *p);\n";
  bool any_foreign = false;
  for (const ProcDecl *p : file->procs) any_foreign = any_foreign || (p->foreign && !p->check_unit);
  if (any_foreign) {
    s += "\n/* Provided by the host (#foreign). */\n";
    for (const ProcDecl *p : file->procs)
      if (p->foreign && !p->check_unit) s += em.prototype(p, true) + ";\n";
  }
  s += "\n#ifdef __cplusplus\n}\n#undef _Bool\n#endif\n#undef COAX_LAYOUT\n#undef COAX_ALIGNOF\n";
  return s;
}

std::string layout_report(const File *file) {
  std::vector<Type> types;collect_types(file,&types);
  bool sums=false;for(Type t:types)sums=sums || is_sum(t);
  std::string s=sums ? "coax-layout-sums-lp64.v1\n" : "";
  if(sums)for(Type t:types)if(is_sum(t)){
    s+=std::string(type_name(t))+"  sum size "+std::to_string(t->size)+"  align "+std::to_string(t->align)+"  tag u32@0  payload@"+std::to_string(t->sum_payload_offset)+"\n";
    for(int32_t i=0;i<sum_count(t);i++)s+="  "+std::to_string(i)+": "+type_name(sum_payload(t,i))+"\n";
  }
  char buf[256];
  for (const StructDecl *d : file->structs) {
    // an instance is listed by its type: Pair(int)
    snprintf(buf, sizeof buf, "%s  size %d  align %d\n", d->origin ? type_name(d->type) : to_std(d->name).c_str(), d->type->size, d->type->align);
    s += buf;
    int32_t end = 0;
    for (const Field &f : d->fields) {
      if (f.offset > end) {
        snprintf(buf, sizeof buf, "  %6d  %4d  (padding)\n", end, f.offset - end);
        s += buf;
      }
      snprintf(buf, sizeof buf, "  %6d  %4d  %s: %s\n", f.offset, f.type->size, to_std(f.name).c_str(), type_name(f.type));
      s += buf;
      end = f.offset + f.type->size;
    }
    if (d->type->size > end && d->fields.count) {
      snprintf(buf, sizeof buf, "  %6d  %4d  (padding)\n", end, d->type->size - end);
      s += buf;
    }
  }
  for (const EnumDecl *d : file->enums) {
    snprintf(buf, sizeof buf, "%s  enum %s  size %d\n", to_std(d->name).c_str(), type_name(d->type->elem), d->type->size);
    s += buf;
    for (const EnumMember &m : d->members) {
      std::string v = d->type->elem->is_signed ? std::to_string((int64_t)m.bits) : std::to_string(m.bits);
      snprintf(buf, sizeof buf, "  %s = %s\n", to_std(m.name).c_str(), v.c_str());
      s += buf;
    }
  }
  if (s.empty()) s = "no structs or enums\n";
  return s;
}

}  // namespace coax

namespace coax {
std::string debug_source_hash(const std::string &text) {
#ifndef COAX_BOOTSTRAP_IMPORTER
  uint8_t out[64];auto digest=S_hash({text.data(),(int64_t)text.size()});
  if(S_hex(digest,{out,64}))return std::string((char*)out,64);
#endif
  return ""; // build-only stage0 refuses --source-map; no native hash fallback
}
// The SHA-256 of a unit's bytes, computed once for those bytes: it is kept on
// the unit's lex, which a resident compiler holds between compiles.
static std::string unit_text_sha(const SourceUnit &unit) {
  if(!unit.lexed)return debug_source_hash(unit.text);
  if(unit.lexed->text_sha.empty()){unit.lexed->text_sha=debug_source_hash(unit.text);if(!unit.lexed->text_sha.empty())serve_keep_unit(unit.lexed);}
  return unit.lexed->text_sha;
}
std::string emit_debug_map(const File *file) {
  Emitter em{file,{}};
  std::string out="{\"schema_version\":1,\"sources\":[";
  bool first=true;
  for (const auto &unit:file->src->units) {out+=(first?"":",")+json_string(unit->canonical);first=false;}
  out+="],\"source_hashes\":{";first=true;
  for(const auto &unit:file->src->units) {out+=(first?"":",")+json_string(unit->canonical)+":"+json_string(unit_text_sha(*unit));first=false;}
  out+="},\"functions\":[";first=true;
  for (const auto *p:file->procs) {
    if(p->foreign) continue;
    auto point=source_point(file->src,p->loc);
    out+=(first?"":",")+std::string("{\"name\":")+json_string(to_std(p->name))+",\"c_name\":"+json_string(em.proc_name(p))+",\"file\":"+json_string(debug_path(file->src,p->loc))+",\"line\":"+std::to_string(point.loc.line)+",\"variables\":[";first=false;
    bool variable_first=true;
    auto variable=[&](Str name,Type type,Loc loc,const char *role) {
      auto at=source_point(file->src,loc);
      out+=(variable_first?"":",")+std::string("{\"name\":")+json_string(to_std(name))+",\"c_name\":"+json_string(em.local_name(name))+",\"type\":"+json_string(type->name)+",\"role\":"+json_string(role)+",\"line\":"+std::to_string(at.loc.line)+"}";variable_first=false;
    };
    for(const auto &arg:p->params) variable(arg.name,arg.type,arg.loc,"parameter");
    std::function<void(const Stmt*)> walk=[&](const Stmt *s) {
      if(!s) return;
      if(s->kind==StmtKind::var) variable(s->name,s->type,s->loc,"local");
      if(s->kind==StmtKind::for_range || s->kind==StmtKind::for_each) {
        variable(s->name,s->type,s->loc,"loop");
        if(s->name2.count) variable(s->name2,T_INT,s->name2_loc,"loop");
      }
      for(const auto *child:s->body) walk(child);
      walk(s->then_);walk(s->else_);
      for(const SwitchCase *arm:s->cases){if(arm->binding)variable(arm->binding->name,arm->binding->type,arm->binding->loc,"case");walk(arm->body);}
    };
    walk(p->body);out+="]}";
  }
  return out+"]}\n";
}

struct StackProcCInfo {
  const ProcDecl *proc = nullptr;
  std::string c_symbol;
  std::string wrapper_c_symbol;
  std::vector<std::string> helper_calls;
};

struct StackCPlan {
  std::string c_source;
  bool has_c_main_wrapper = false;
  std::string main_body_symbol;
  std::vector<StackProcCInfo> procs;
  std::map<std::string, std::vector<std::string>> runtime_helper_edges;
};

namespace {
void strip_c_comments_and_literals(const std::string &src, std::string *clean) {
  clean->assign(src.size(), ' ');
  size_t i = 0;
  const size_t n = src.size();
  while (i < n) {
    if (i + 1 < n && src[i] == '/' && src[i + 1] == '/') {
      while (i < n && src[i] != '\n') i++;
      continue;
    }
    if (i + 1 < n && src[i] == '/' && src[i + 1] == '*') {
      i += 2;
      while (i + 1 < n && !(src[i] == '*' && src[i + 1] == '/')) {
        if (src[i] == '\n') (*clean)[i] = '\n';
        i++;
      }
      if (i + 1 < n) i += 2;
      continue;
    }
    if (src[i] == '"' || src[i] == '\'') {
      const char q = src[i++];
      while (i < n) {
        if (src[i] == '\\') { i += (i + 1 < n) ? 2 : 1; continue; }
        if (src[i] == '\n') { (*clean)[i] = '\n'; i++; break; }
        if (src[i++] == q) break;
      }
      continue;
    }
    (*clean)[i] = src[i];
    i++;
  }
}

void collect_clean_coax_calls(std::string_view text, std::vector<std::string> *out) {
  auto is_id = [](char c) { return std::isalnum((unsigned char)c) || c == '_'; };
  const char *d = text.data();
  const size_t n = text.size();
  std::set<std::string> seen;
  for (size_t i = 0; i < n;) {
    if (!is_id(d[i]) || (i > 0 && is_id(d[i - 1]))) { i++; continue; }
    size_t j = i + 1;
    while (j < n && is_id(d[j])) j++;
    size_t k = j;
    while (k < n && (d[k] == ' ' || d[k] == '\t')) k++;
    if (k < n && d[k] == '(' && j - i > 5 && memcmp(d + i, "coax_", 5) == 0) {
      seen.emplace(d + i, j - i);
    }
    i = j;
  }
  out->assign(seen.begin(), seen.end());
}

void collect_runtime_helper_defs(const std::string &runtime_src,
                                 std::map<std::string, std::vector<std::string>> *edges_out) {
  std::string clean;
  strip_c_comments_and_literals(runtime_src, &clean);
  auto is_id = [](char c) { return std::isalnum((unsigned char)c) || c == '_'; };
  const size_t n = clean.size();
  size_t i = 0;
  while (i < n) {
    if (clean[i] == '#') {
      while (i < n && clean[i] != '\n') {
        if (clean[i] == '\\' && i + 1 < n && clean[i + 1] == '\n') i += 2;
        else i++;
      }
      continue;
    }
    if (clean[i] != '{') { i++; continue; }
    // Walk backwards from '{' across ') ... coax_name(' to identify helper definition name.
    size_t b = i;
    while (b > 0 && std::isspace((unsigned char)clean[b - 1])) b--;
    std::string def_name;
    if (b > 0 && clean[b - 1] == ')') {
      int pdepth = 0;
      size_t p = b;
      while (p > 0) {
        p--;
        if (clean[p] == ')') pdepth++;
        else if (clean[p] == '(') {
          pdepth--;
          if (pdepth == 0) break;
        }
      }
      if (pdepth == 0) {
        size_t ne = p;
        while (ne > 0 && std::isspace((unsigned char)clean[ne - 1])) ne--;
        size_t ns = ne;
        while (ns > 0 && is_id(clean[ns - 1])) ns--;
        if (ne - ns > 5 && clean.compare(ns, 5, "coax_") == 0) def_name = clean.substr(ns, ne - ns);
      }
    }
    int depth = 1;
    const size_t body_start = i + 1;
    i++;
    while (i < n && depth > 0) {
      if (clean[i] == '{') depth++;
      else if (clean[i] == '}') depth--;
      i++;
    }
    const size_t body_end = (i > 0 && depth == 0) ? (i - 1) : i;
    if (!def_name.empty() && body_end >= body_start) {
      std::vector<std::string> calls;
      collect_clean_coax_calls(std::string_view(clean.data() + body_start, body_end - body_start), &calls);
      auto &vec = (*edges_out)[def_name];
      for (const std::string &c : calls) if (c != def_name) vec.push_back(c);
    }
  }
  for (const char *op : {"add", "sub", "mul", "neg", "div", "mod", "shl", "shr"}) {
    for (const char *ty : {"s8", "s16", "s32", "s64", "u8", "u16", "u32", "u64"}) {
      (*edges_out)[std::string("coax_") + op + "_" + ty].push_back("coax_trap");
    }
  }
  for (auto &[_, vec] : *edges_out) {
    std::sort(vec.begin(), vec.end());
    vec.erase(std::unique(vec.begin(), vec.end()), vec.end());
  }
}
} // namespace

StackCPlan emit_c_for_stack(const File *file, const EmitOptions &in_opts, const std::unordered_set<const ProcDecl *> &root_procs) {
  EmitOptions opts = in_opts;
  opts.split = 0;
  opts.cuda = false;
  opts.metal = false;
  opts.metal_compute = false;

  StackCPlan plan;
  Emitter em{file, opts};
  bool prune_active = false;
  std::unordered_set<const ProcDecl *> reached = reachable_procs(file, opts, &prune_active);
  std::set<const ProcDecl *> called = prune_active ? std::set<const ProcDecl *>{} : called_instances(file);

  // Also ensure every requested stack root and its transitive callees are emitted.
  if (!root_procs.empty()) {
    std::vector<const ProcDecl *> work;
    auto push_proc = [&](const ProcDecl *p) {
      if (!p || p->check_unit) return;
      if (prune_active) {
        if (reached.insert(p).second) work.push_back(p);
      } else {
        if (p->origin) called.insert(p);
        if (reached.insert(p).second) work.push_back(p);
      }
    };
    for (const ProcDecl *r : root_procs) push_proc(r);
    std::function<void(const Expr *)> walk_e = [&](const Expr *e) {
      if (!e) return;
      if (e->kind == ExprKind::call && e->proc) push_proc(e->proc);
      walk_e(e->lhs); walk_e(e->rhs); walk_e(e->third);
      for (const Expr *a : e->args) walk_e(a);
      for (const FieldInit &f : e->fields) walk_e(f.value);
    };
    std::function<void(const Stmt *)> walk_s = [&](const Stmt *st) {
      if (!st) return;
      walk_e(st->expr); walk_e(st->expr2); walk_e(st->target);
      for (const ContractClause &inv : st->invariants) walk_e(inv.expr);
      for (const Stmt *c : st->body) walk_s(c);
      walk_s(st->then_); walk_s(st->else_);
      for (const SwitchCase *arm : st->cases) walk_s(arm->body);
    };
    while (!work.empty()) {
      const ProcDecl *p = work.back();
      work.pop_back();
      for (const ContractClause &c : p->contracts) walk_e(c.expr);
      walk_s(p->body);
    }
  }

  auto emitted = [&](const ProcDecl *p) {
    return !p->check_unit && (prune_active ? reached.count(p) != 0 : (!p->origin || called.count(p)));
  };

  bool has_main = false;
  std::string main_body_sym;
  for (const ProcDecl *p : file->procs) {
    if (!p->foreign && !p->check_unit && str_eq(p->name, "main")) {
      has_main = true;
      main_body_sym = em.proc_name(p);
    }
  }
  plan.has_c_main_wrapper = !opts.library && !opts.bpf && has_main;
  plan.main_body_symbol = main_body_sym;

  std::unordered_set<std::string> proc_syms;
  for (const ProcDecl *p : file->procs) {
    if (!emitted(p)) continue;
    proc_syms.insert(em.proc_name(p));
    if (!p->foreign) proc_syms.insert(em.ref_proc_name(p));
    if (em.needs_decreases_helper(p)) proc_syms.insert(em.decreases_check_name(p));
    if (p->foreign && !opts.bpf && p->contracts.count > 0) proc_syms.insert(em.foreign_contract_name(p));
  }

  std::string functions;
  std::vector<std::string> keep_syms;
  for (const ProcDecl *p : file->procs) {
    if (!emitted(p)) continue;
    std::string fn = em.function(p);
    functions += fn;

    StackProcCInfo info;
    info.proc = p;
    if (p->foreign) {
      info.c_symbol = em.proc_name(p);
      if (!opts.bpf && p->contracts.count > 0) {
        info.wrapper_c_symbol = em.foreign_contract_name(p);
        if (root_procs.count(p) && !opts.split) keep_syms.push_back(info.wrapper_c_symbol);
      }
    } else {
      const uint64_t rmask = em.by_ref_mask(p);
      info.c_symbol = rmask ? em.ref_proc_name(p) : em.proc_name(p);
      const bool is_static = !p->export_c && p->bpf_sec.count == 0;
      const bool covered_by_main = plan.has_c_main_wrapper && str_eq(p->name, "main");
      if (is_static && !covered_by_main && root_procs.count(p)) {
        keep_syms.push_back(info.c_symbol);
      }
    }
    if (!fn.empty()) {
      std::string clean_fn;
      strip_c_comments_and_literals(fn, &clean_fn);
      const size_t open_brace = clean_fn.find('{');
      if (open_brace != std::string::npos) {
        std::vector<std::string> raw_calls;
        collect_clean_coax_calls(std::string_view(clean_fn.data() + open_brace, clean_fn.size() - open_brace), &raw_calls);
        for (const std::string &c : raw_calls) {
          if (!proc_syms.count(c)) info.helper_calls.push_back(c);
        }
      }
    }
    plan.procs.push_back(std::move(info));
  }

  std::vector<Type> all;
  collect_types(file, &all);
  std::string hosted = (opts.library && !opts.bpf) ? state_defaults(file, em) : std::string();
  const std::string inv_uses = functions + hosted;
  std::string inv_protos;
  std::string invs = invariant_functions(file, em, &inv_protos, &all, &inv_uses);
  const std::string init_uses = invs + inv_uses;
  std::string inits = init_functions(file, em, nullptr, &all, &init_uses, opts.library && !opts.bpf);
  const std::string uses = inits + init_uses;
  std::string shows = opts.freestanding ? std::string() : show_functions(file, em, &uses, nullptr, &all);

  TypeWriter types;
  types.forward_structs(file);
  for (Type t : all) types.need(t);
  types.layout_asserts(file);

  const std::string view_uses = uses + shows;
  std::string runtime_helpers;
  std::string s = "/* Generated by coax0 for -fstack-usage verification. */\n";
  if (opts.bpf) {
    s += BPF_RUNTIME;
    runtime_helpers += BPF_RUNTIME;
  } else {
    s += "static const char *coax_source_path = \"" + escape_path(file->src->path) + "\";\n";
    std::string sr = source_runtime(file, false, opts.freestanding, opts.no_float);
    s += sr;
    runtime_helpers += sr;
  }
  if (em.strict_math) { std::string sm = strict_math_runtime(opts.freestanding); s += sm; runtime_helpers += sm; }
  if (em.transactions) { std::string tx = transaction_runtime(); s += tx; runtime_helpers += tx; }
  if (em.parallel_for_used) { std::string pf = parallel_for_runtime(opts.freestanding); s += pf; runtime_helpers += pf; }
  if (em.erasure) { s += ZERO_RUNTIME; runtime_helpers += ZERO_RUNTIME; }
  if (em.barrier) { s += BARRIER_RUNTIME; runtime_helpers += BARRIER_RUNTIME; }
  if (em.inlined) { s += INLINE_RUNTIME; runtime_helpers += INLINE_RUNTIME; }
  if (em.wrapping) { s += WRAP_RUNTIME; runtime_helpers += WRAP_RUNTIME; }
  if (em.intops) { s += INTOPS_RUNTIME; runtime_helpers += INTOPS_RUNTIME; }
  if (em.versioned) { s += IV_RUNTIME; runtime_helpers += IV_RUNTIME; }
  s += "#define COAX_LAYOUT(c, m) _Static_assert(c, m)\n";
  s += "\n/* Types */\n" + types.out;
  if (em.wide) { s += WIDE_RUNTIME; runtime_helpers += WIDE_RUNTIME; }
  std::string vh = view_helpers(&view_uses, opts.bpf);
  s += vh;
  runtime_helpers += vh;
  if (em.transactions) { std::string tc = transaction_captures(types.done); s += tc; runtime_helpers += tc; }
  if (!em.ct_values.empty()) {
    s += "\n/* Values computed at compile time */\n";
    for (size_t i = 0; i < em.ct_values.size(); i++) {
      const Expr *e = em.ct_values[i];
      s += "static const " + c_type(e->type) + " coax_k" + std::to_string(i) + " = " + em.init_list(*e->ct) + ";\n";
    }
  }
  s += "\n" + inits + shows + inv_protos + "\n";
  runtime_helpers += inits;
  runtime_helpers += shows;
  runtime_helpers += invs;
  runtime_helpers += hosted;

  for (const ProcDecl *p : file->procs) if (emitted(p)) {
    s += em.prototype(p) + ";\n";
    if (p->foreign && !opts.bpf && p->contracts.count > 0) s += em.foreign_contract_prototype(p) + ";\n";
    if (em.needs_decreases_helper(p)) s += em.decreases_check_prototype(p) + ";\n";
  }
  s += invs;
  s += functions;
  s += hosted;
  if (!keep_syms.empty()) {
    s += "\n#if defined(__GNUC__)\n__attribute__((used))\n#endif\nstatic const void * const coax_su_keep_[] = {";
    for (size_t i = 0; i < keep_syms.size(); i++) {
      if (i) s += ", ";
      s += "(const void *)&" + keep_syms[i];
    }
    s += "};\n";
  }
  if (opts.bpf) {
    std::string lic = file->bpf_license.count ? to_std(file->bpf_license) : std::string("GPL");
    s += "\nchar _license[] SEC(\"license\") = \"" + escape_path(lic) + "\";\n";
  }
  if (plan.has_c_main_wrapper) s += "\nint main(void) {\n  coax_p_main();\n  return 0;\n}\n";

  collect_runtime_helper_defs(runtime_helpers, &plan.runtime_helper_edges);
  plan.c_source = std::move(s);
  return plan;
}
} // namespace coax
