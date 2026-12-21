// coax0 driver and C++ unity frontend. The build-only stage0 compiles the
// Coax compiler modules to C11, which are linked into the final compiler.
//
//   coax run     file.coax [--release]               compile and run
//   coax build   file.coax [-o out] [--release] [--keep-c]
//   coax lib     file.coax [-o out.o] [--release] [--keep-c]
//                                                    an object file of the #export_c procedures
//   coax header  file.coax [-o out.h]                the C header for those procedures
//   coax c       file.coax [--release] [--lib]       print the generated C
//   coax cuda    file.coax [--release]               CUDA C for NVRTC (the compute subset)
//   coax metal-compute file.coax [--release]         Metal compute kernels (the same subset)
//   coax spirv   file.coax [--kernel NAME | --fill A[,B,C,D] | --stroke NAME | --vertex V --fragment F [--tree]] [-o out.spv]
//                                                    SPIR-V for Vulkan (the Metal scalar profile)
//   coax check   file.coax                           check without invoking C
//   coax layout  file.coax                           struct and enum layouts
//   coax test    file.coax [--steps N] [--only S] [--list]  run every #test and #forall (or those named with S; --list names them)
//   coax mutate  file.coax [--jobs N] [--shard I/N] [--merge RECORD]...
//                                                    mutate the code; every mutant must fail a check
//   coax explain CODE | --all [--markdown]           what an error code means
//   coax vocab   NAME...                             a library name, keyword, error code or foreign spelling
//   coax version
//
// --json prints diagnostics as one JSON object per line on stderr.
// The C compiler is $COAX_CC, or cc.
#include "coax.h"
#include <atomic>
#include <charconv>
#include <fstream>
#include <mutex>
#include <system_error>
#include <thread>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#include "release.h"
#include "host_shim.h"

#ifdef COAX_BOOTSTRAP_IMPORTER
#include "budget.h"
#include "profiles.h"
#include "check-domains.h"
#include "errors-pass.h"
#include "cli-args-pass.h"
#include "diagnostics-pass.h"
#include "mutation-schedule.h"
#include "sources.h"
#include "verify-pass.h"
#include "jobs-pass.h"
#include "trap-elide.h"
#include "emit-c-pass.h"
#include "eval-pass.h"
#else
#include "proto_importer.h"
#endif

#include <chrono>
#include <map>

namespace coax {
// Host phase timings: --timings FILE (or --timings-json FILE) writes JSON,
// --timings-table prints a table on stderr. Monotonic clock observations are
// host effects, never interpreted #run work. With neither flag, on() is false
// and no phase reads the clock.
struct TimedCheck {std::string kind,name,phase;double seconds;uint64_t steps,cases;bool passed,reused=false;};
struct TimedLibrary {std::string path;double seconds;bool cached,checks;};
struct NativeTimings {
  std::string path,source_map;
  bool table=false;
  std::map<std::string,double> seconds,detail;  // detail: parts of a phase (check.checker ...), never summed with seconds
  std::map<std::string,uint64_t> work;            // work units of a phase (checker_nodes, generic_instances, borrow_work ...)
  std::vector<TimedCheck> checks;                // each #test/#forall run (coax test, or an #authority file's checks)
  std::vector<TimedLibrary> libraries;           // each loaded unit's standalone check (cached or run)
  const char *check_phase="test";
  std::string parallel;                          // how the #authority checks ran (parallel_checks), "" when they did not
  size_t generated_bytes=0,instances=0,instance_bytes=0;
  uint64_t run_steps=100000, evaluated_steps=0, peak_slots=0, peak_containers=0, peak_string_bytes=0, traversal_work=0;
  std::chrono::steady_clock::time_point start=std::chrono::steady_clock::now();
  bool on() const {return !path.empty() || table;}
} g_timings;
static double seconds_since(std::chrono::steady_clock::time_point t) {return std::chrono::duration<double>(std::chrono::steady_clock::now()-t).count();}
struct TimedPhase {
  const char *name;
  bool timed=g_timings.on();
  std::chrono::steady_clock::time_point start=timed?std::chrono::steady_clock::now():std::chrono::steady_clock::time_point{};
  ~TimedPhase() {if(timed && g_timings.on())g_timings.seconds[name]+=seconds_since(start);}
};
// Consecutive parts of one phase: lap(name) adds the time since the last lap to detail[name].
struct TimedLaps {
  bool timed=g_timings.on();
  std::chrono::steady_clock::time_point last=timed?std::chrono::steady_clock::now():std::chrono::steady_clock::time_point{};
  void lap(const char *name) {if(!timed)return;auto now=std::chrono::steady_clock::now();g_timings.detail[name]+=std::chrono::duration<double>(now-last).count();last=now;}
};
// Per-declaration costs (--timings, #12925): the "declarations" report names
// what a slow compile spent its time and work on. A generic instance's work
// is its template's. Work units: checked tree nodes of the declaration's own
// body (instances: their bodies), compile-time steps and generated C bytes.
// Seconds: compile-time evaluation (a constant another constant needed first
// is charged to the one that asked) and C emission. #authority/#test check
// runs are in "checks", with their own seconds and steps.
struct DeclCost {
  std::string kind,name,path;int32_t line=0;
  double eval_seconds=0,emit_seconds=0;
  uint64_t nodes=0,instances=0,instance_nodes=0,eval_steps=0,c_bytes=0;
  double seconds() const {return eval_seconds+emit_seconds;}
  uint64_t work() const {return nodes+instance_nodes+eval_steps;}
};
struct DeclCosts {
  std::map<const void*,DeclCost> by_decl;
  size_t top=20;  // --timings-top N
  // The record for decl (created with its kind, name and place on first use); null when timings are off.
  DeclCost *at(const File *file,const void *decl,const char *kind,Str name,Loc loc) {
    if(!g_timings.on() || !decl)return nullptr;
    auto [it,fresh]=by_decl.try_emplace(decl);
    if(fresh){it->second.kind=kind;it->second.name=std::string(name.data,(size_t)name.count);it->second.line=loc.line;
      if(file && file->src){SourcePoint p=source_point(file->src,loc);it->second.path=p.path;it->second.line=p.loc.line;}}
    return &it->second;
  }
} g_decl_costs;
struct DeclClock {  // adds the seconds since it started to *into, when timings are on
  double *into;std::chrono::steady_clock::time_point start;
  explicit DeclClock(double *into):into(into),start(into?std::chrono::steady_clock::now():std::chrono::steady_clock::time_point{}) {}
  ~DeclClock(){if(into)*into+=seconds_since(start);}
};
// Short bursts of pure work over a range, on threads (#13142): each worker
// takes [begin, end) slices of [0, count) and its own number. The slices are
// disjoint and what a slice computes never depends on another, so the result
// is the sequential one. Never more than 16 threads, the cores, COAX_JOBS, or
// one per `grain` items; one thread runs it inline. Every thread has ended
// before this returns, so no fork happens with one running.
static bool g_in_library_child = false;
static unsigned burst_threads(size_t count, size_t grain) {
  if (g_in_library_child) return 1;
  unsigned most = std::thread::hardware_concurrency();
  if (most == 0) most = 1;
  if (const char *env = getenv("COAX_JOBS")) { char *end = nullptr; const unsigned long v = strtoul(env, &end, 10); if (end && !*end && v > 0) most = (unsigned)std::min<unsigned long>(most, v); }
  if (const char *env = getenv("COAX_BURST_THREADS")) { char *end = nullptr; const unsigned long v = strtoul(env, &end, 10); if (end && !*end && v > 0) most = (unsigned)std::min<unsigned long>(most, v); }
  most = std::min<unsigned>(most, 16);
  return (unsigned)std::max<size_t>(1, std::min<size_t>(most, grain ? count / grain : count));
}
template <class F> static void burst(size_t count, size_t grain, F &&work) {
  const unsigned threads = burst_threads(count, grain);
  if (threads <= 1) { work((size_t)0, count, 0u); return; }
  // Slices smaller than a thread's share, handed out in order, so an uneven range still balances.
  const size_t slice = std::max<size_t>(1, count / ((size_t)threads * 8));
  std::atomic<size_t> next{0};
  auto run = [&](unsigned worker) {
    for (;;) {
      const size_t begin = next.fetch_add(slice, std::memory_order_relaxed);
      if (begin >= count) return;
      work(begin, std::min(count, begin + slice), worker);
    }
  };
  std::vector<std::thread> pool;
  pool.reserve(threads - 1);
  // A thread the system will not start is one worker fewer: the others take its slices.
  try { for (unsigned t = 1; t < threads; t++) pool.emplace_back(run, t); } catch (const std::system_error &) {}
  run(0);
  for (auto &t : pool) t.join();
}
}  // namespace coax

#include "check.cpp"
namespace coax {
bool idiom_repair(const std::string &text, size_t offset, const char *code, const std::string &message, IdiomRepair *out) {
  if (offset > (size_t)INT64_MAX) return false;
  const std::string_view cv(code ? code : "");
  for (size_t cap = 512;; cap *= 2) {
    std::vector<uint8_t> mb(cap), fb(cap);
    const auto r = DRE_idiom_repair({text.data(), (int64_t)text.size()}, (int64_t)offset, {cv.data(), (int64_t)cv.size()},
                                    {message.data(), (int64_t)message.size()}, {mb.data(), (int64_t)cap}, {fb.data(), (int64_t)cap});
    if (r.overflow) continue;
    if (!r.applied) return false;
    out->recode = r.recode;
    out->message.assign((const char *)mb.data(), (size_t)r.msg_len);
    out->fix.assign((const char *)fb.data(), (size_t)r.fix_len);
    return true;
  }
}
}  // namespace coax
// Host C++ bridge to the self-hosted #authority Coax evaluator & counterexample
// shrinker (coax/lib/compiler/eval/{memory,ops,shrink,lend,state,core,probe,exec}.coax, R25 #34).
#include "coax.h"

#include <algorithm>
#include <cmath>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

namespace coax {

thread_local ActiveEvalMutant g_eval_mutant{};

// Physical graph observation shared with the C envelope's capture helpers (emit_c.cpp).
static bool transaction_views(Type t) {
  if (!t) return false;
  if (t->transaction_presence) return t->transaction_presence == 2;
  bool yes = t->kind == TypeKind::view && t->length == 0;
  if (t->kind == TypeKind::array) yes = transaction_views(t->elem);
  if (t->kind == TypeKind::struct_) for (const auto &f : t->struct_decl->fields) yes = yes || transaction_views(f.type);
  if (t->kind == TypeKind::optional || t->kind == TypeKind::result) yes = transaction_views(t->elem);
  if (t->kind == TypeKind::result) yes = yes || transaction_views(t->sum_error);
  if (t->kind == TypeKind::union_) for (const auto &v : t->union_decl->variants) yes = yes || transaction_views(v.type);
  t->transaction_presence = yes ? 2 : 1;
  return yes;
}

static inline Loc ag_loc_to_loc(coax_t_AG_Loc l) { return {(int32_t)l.line, (int32_t)l.column, (int32_t)l.offset}; }
static inline coax_t_AG_Loc loc_to_ag_loc(Loc l) { return {l.line, l.col, l.offset}; }

static int64_t lend_mode_env() {
  const char *s = getenv("COAX_LEND_ARGS");
  if (!s) return 1;
  if (strcmp(s, "0") == 0) return 0;
  if (strcmp(s, "check") == 0) return 2;
  return 1;
}

static const ProcDecl *proc_from_input(const CheckInput *inp, int64_t pid) {
  if (!inp || pid <= 0 || (size_t)pid >= inp->objects.size() || (size_t)pid >= inp->ag_nodes.size()) return nullptr;
  if (inp->ag_nodes[(size_t)pid].kind != 64u) return nullptr;
  return static_cast<const ProcDecl *>(inp->objects[(size_t)pid]);
}

struct EvalArena {
  std::weak_ptr<CheckInput> weak_input;
  std::shared_ptr<CtMemory> emit_mem;
  coax_t_EVM_Mem evm{};
  zvec<coax_t_EVM_Storage> storages;
  zvec<coax_t_EVM_Val> slots_buf;
  zvec<coax_t_EVM_Str> strs;
  zvec<uint8_t> str_bytes;
  zvec<coax_t_EVM_Holder> ht;
  zvec<coax_t_EVM_Val> frozen_vals;
  int64_t frozen_count = 0, synced_frozen = 0;
  std::vector<Value *> frozen_ptrs;
  std::vector<Str> frozen_strs;
  zvec<uint8_t> const_state, struct_defs, slot_resolved;
  zvec<int32_t> local_slots;
  zvec<int64_t> scc_reps;
  bool scc_from_trap_elide = false;
  std::vector<int32_t> run_expr_ids, assert_decl_ids;

  ~EvalArena() {
    if (emit_mem) emit_mem->clear_cycles();
  }

  void ensure_capacities(uint64_t want_slots, uint64_t want_containers) {
    const size_t min_cont = (size_t)evm.storage_bump + (size_t)std::min<uint64_t>(want_containers, 4194304ull) + 1024;
    if (storages.size() < min_cont) {
      zvec<coax_t_EVM_Storage> next(std::max<size_t>(min_cont, storages.size() * 2));
      if (!storages.empty() && evm.storage_bump > 0)
        memcpy(next.data(), storages.data(), std::min<size_t>((size_t)evm.storage_bump, storages.size()) * sizeof(coax_t_EVM_Storage));
      storages.swap(next);
    }
    const uint64_t capped_slots = std::min<uint64_t>(want_slots, 67108864ull);
    const size_t mult = capped_slots <= (1ull << 20) ? 4 : 2;
    const size_t min_slots = (size_t)evm.slot_bump + (size_t)capped_slots * mult + 4096;
    if (slots_buf.size() < min_slots) {
      zvec<coax_t_EVM_Val> next(std::max<size_t>(min_slots, slots_buf.size() * 2));
      if (!slots_buf.empty() && evm.slot_bump > 0)
        memcpy(next.data(), slots_buf.data(), std::min<size_t>((size_t)evm.slot_bump, slots_buf.size()) * sizeof(coax_t_EVM_Val));
      slots_buf.swap(next);
    }
    const size_t min_strs = (size_t)evm.str_bump + 262144;
    if (strs.size() < min_strs) {
      zvec<coax_t_EVM_Str> next(std::max<size_t>(min_strs, strs.size() * 2));
      if (!strs.empty() && evm.str_bump > 0)
        memcpy(next.data(), strs.data(), std::min<size_t>((size_t)evm.str_bump, strs.size()) * sizeof(coax_t_EVM_Str));
      strs.swap(next);
    }
    const size_t min_sbytes = (size_t)evm.str_byte_bump + (size_t)CB_string_live_limit() + 65536;
    if (str_bytes.size() < min_sbytes) {
      zvec<uint8_t> next(min_sbytes);
      if (!str_bytes.empty() && evm.str_byte_bump > 0)
        memcpy(next.data(), str_bytes.data(), std::min<size_t>((size_t)evm.str_byte_bump, str_bytes.size()));
      str_bytes.swap(next);
    }
  }

  void sync_from_ct_memory(const CtMemory *m) {
    evm.slot_limit = m->slot_limit;
    evm.container_limit = m->container_limit;
    evm.string_limit = CB_string_live_limit();
    evm.near_pct = capacity_near_percent();
    evm.peak_slots = m->peak_slots;
    evm.peak_containers = m->peak_containers;
    evm.string_peak_bytes = m->string_peak_bytes;
    evm.at_peak_slots = m->at_peak_slots;
    evm.snapshot_from = m->snapshot_from;
    ensure_capacities(m->slot_limit, m->container_limit);
  }

  void sync_to_ct_memory(CtMemory *m, const File *file = nullptr) const {
    const CheckInput *inp = file ? file->check_input.get() : nullptr;
    std::shared_ptr<CheckInput> locked;
    if (!inp) { locked = weak_input.lock(); inp = locked.get(); }
    m->slots = evm.slots;
    m->containers = evm.containers;
    m->string_bytes = evm.string_bytes;
    m->peak_slots = evm.peak_slots;
    m->peak_containers = evm.peak_containers;
    m->string_peak_bytes = evm.string_peak_bytes;
    m->at_peak_slots = evm.at_peak_slots;
    m->snapshot_from = evm.snapshot_from;
    m->at_peak.clear();
    for (int64_t i = 0; i < evm.at_peak_count && i < 5; i++) {
      const auto &h = evm.at_peak.e[i];
      m->at_peak.push_back({ag_loc_to_loc(h.origin), proc_from_input(inp, h.proc_id), h.slots, h.storages});
    }
    m->at_failure.clear();
    for (int64_t i = 0; i < evm.at_failure_count && i < 5; i++) {
      const auto &h = evm.at_failure.e[i];
      m->at_failure.push_back({ag_loc_to_loc(h.origin), proc_from_input(inp, h.proc_id), h.slots, h.storages});
    }
  }

  void reset_peaks(CtMemory *m) noexcept {
    evm.slot_limit = m->slot_limit;
    evm.container_limit = m->container_limit;
    evm.string_limit = CB_string_live_limit();
    evm.near_pct = capacity_near_percent();
    EVE_mem_reset_peaks_c({&evm, 1}, {storages.data(), (int64_t)storages.size()}, {ht.data(), (int64_t)ht.size()});
    try { sync_to_ct_memory(m, nullptr); } catch (...) {}
  }

  void release_file_roots(CtMemory *m) noexcept {
    for (int64_t i = 0; i < frozen_count; i++) {
      const auto fv = frozen_vals[(size_t)i];
      if (fv.agg_id > 0)
        EVE_mem_dec_storage_c({&evm, 1}, {storages.data(), (int64_t)storages.size()},
                              {slots_buf.data(), (int64_t)slots_buf.size()}, {strs.data(), (int64_t)strs.size()}, fv.agg_id);
      if (fv.str_id > 0)
        EVE_mem_dec_str_c({&evm, 1}, {strs.data(), (int64_t)strs.size()}, fv.str_id);
      frozen_vals[(size_t)i] = {};
    }
    frozen_count = 0;
    synced_frozen = 0;
    m->slots = evm.slots;
    m->containers = evm.containers;
    m->string_bytes = evm.string_bytes;
    m->live_count = (uint64_t)evm.live_count;
  }

  void clear_cycles(CtMemory *m) noexcept {
    EVE_mem_clear_cycles_c({&evm, 1}, {storages.data(), (int64_t)storages.size()},
                           {slots_buf.data(), (int64_t)slots_buf.size()}, {strs.data(), (int64_t)strs.size()});
    m->slots = evm.slots;
    m->containers = evm.containers;
    m->string_bytes = evm.string_bytes;
    m->live_count = (uint64_t)evm.live_count;
  }

  std::shared_ptr<CtStorage> make_emit_storage() {
    CtStorage *raw = new CtStorage(emit_mem);
    std::shared_ptr<CtStorage> res(raw, [mem = emit_mem](CtStorage *p) { mem->dispose(p); });
    emit_mem->remember(res);
    return res;
  }

  Value materialize_val(const File *file, const coax_t_EVM_Val &v) {
    Type t = file_ag_type(file, v.type);
    Value out;
    out.type = t;
    switch (t->kind) {
      case TypeKind::integer: case TypeKind::bool_: case TypeKind::enum_:
        out.bits = v.bits;
        return out;
      case TypeKind::floating:
        memcpy(&out.f, &v.f_bits, 8);
        if (t == &T_F32) out.f = (double)(float)out.f;
        return out;
      case TypeKind::string_: {
        if (v.str_id < 0) {
          const auto &sn = file_ag_nodes(file).data[(size_t)(-v.str_id)];
          out.s = Str{sn.name.count ? sn.name.data + v.offset : "", (int32_t)v.count};
        } else if (v.str_id > 0) {
          const auto &hs = strs[(size_t)v.str_id];
          const int64_t off = hs.off + v.offset, n = v.count;
          auto st = std::make_shared<CtString>(emit_mem, (size_t)n + 1);
          if (n > 0) memcpy(st->bytes.get(), str_bytes.data() + off, (size_t)n);
          st->bytes[(size_t)n] = 0;
          out.s = Str{st->bytes.get(), (int32_t)n};
          out.string_owner = std::move(st);
        } else {
          out.s = Str{"", 0};
        }
        return out;
      }
      case TypeKind::struct_: case TypeKind::array: {
        auto agg = make_emit_storage();
        if (v.agg_id > 0) {
          const auto &sn = storages[(size_t)v.agg_id];
          agg->reserve((size_t)sn.len);
          for (int64_t i = 0; i < sn.len; i++) agg->push_back(materialize_val(file, slots_buf[(size_t)(sn.off + i)]));
        }
        out.agg = std::move(agg);
        return out;
      }
      case TypeKind::union_: case TypeKind::result: case TypeKind::optional: {
        out.sum_tag = v.sum_tag;
        if (v.agg_id > 0 && storages[(size_t)v.agg_id].len > 0) {
          auto agg = make_emit_storage();
          agg->reserve(1);
          agg->push_back(materialize_val(file, slots_buf[(size_t)storages[(size_t)v.agg_id].off]));
          out.agg = std::move(agg);
        }
        return out;
      }
      default:
        return out;
    }
  }
  void sync_expr_from_ag(File *file, Expr *e) {
    if (!e || e->ck_id <= 0) return;
    const auto &an = file_ag_nodes(file).data[(size_t)e->ck_id];
    e->type = file_ag_type(file, an.type);
    e->lhs = e->rhs = e->third = nullptr;
    e->negative = false;
    switch (an.kind) {
      case 16u: e->kind = ExprKind::int_lit; e->int_value = an.value; break;
      case 18u: e->kind = ExprKind::bool_lit; e->int_value = an.value; break;
      case 32u: e->kind = ExprKind::enum_value; e->int_value = an.value; break;
      case 17u: e->kind = ExprKind::float_lit; memcpy(&e->float_value, &an.floating, 8); break;
      case 19u:
        e->kind = ExprKind::string_lit;
        if (an.ct_id >= 0 && (size_t)an.ct_id < frozen_strs.size()) e->text = frozen_strs[(size_t)an.ct_id];
        break;
      case 33u:
        e->kind = ExprKind::ct_value;
        if (an.ct_id >= 0 && (size_t)an.ct_id < frozen_ptrs.size()) e->ct = frozen_ptrs[(size_t)an.ct_id];
        break;
      default: break;
    }
  }

  void sync_ast_after_eval(File *file) {
    if (!file || !file->check_input) return;
    while (synced_frozen < frozen_count) {
      const coax_t_EVM_Val &fv = frozen_vals[(size_t)synced_frozen];
      Value mat = materialize_val(file, fv);
      if (mat.type == &T_STRING) {
        frozen_strs.push_back(mat.s);
        if (mat.string_owner) {
          file->frozen_values.push_back(std::make_unique<Value>(std::move(mat)));
          frozen_ptrs.push_back(file->frozen_values.back().get());
        } else {
          frozen_ptrs.push_back(nullptr);
        }
      } else {
        frozen_strs.push_back({});
        file->frozen_values.push_back(std::make_unique<Value>(std::move(mat)));
        frozen_ptrs.push_back(file->frozen_values.back().get());
      }
      ++synced_frozen;
    }
    for (StructDecl *d : file->structs) {
      if (!d || d->ck_id <= 0 || (size_t)d->ck_id >= struct_defs.size()) continue;
      const uint8_t st = struct_defs[(size_t)d->ck_id];
      if (st == 2 && d->defaults != 2) {
        for (Field &f : d->fields) if (f.init && f.init->ck_id > 0) sync_expr_from_ag(file, f.init);
      }
      d->defaults = st;
    }
    for (ConstDecl *c : file->constants) {
      if (!c || c->ck_id <= 0 || (size_t)c->ck_id >= const_state.size()) continue;
      const uint8_t st = const_state[(size_t)c->ck_id];
      if (st == 2 && c->evaluated != 2 && c->expr && c->expr->ck_id > 0) sync_expr_from_ag(file, c->expr);
      c->evaluated = st;
    }
    const auto nodes = file_ag_nodes(file);
    for (int32_t eid : run_expr_ids) {
      if (eid > 0 && eid < nodes.count && nodes.data[(size_t)eid].kind != 24u) {
        if (Expr *e = static_cast<Expr *>(file_ag_object(file, eid))) {
          if (e->kind == ExprKind::run) sync_expr_from_ag(file, e);
        }
      }
    }
  }

  void refresh_scc(const File *file) {
    if (!file || scc_from_trap_elide || !file->trap_elide) return;
    scc_from_trap_elide = true;
    std::fill(scc_reps.begin(), scc_reps.end(), 0);
    for (const auto &[p, rep] : file->trap_elide->scc_rep) {
      if (p && rep && p->ck_id > 0 && rep->ck_id > 0 && (size_t)p->ck_id < scc_reps.size())
        scc_reps[(size_t)p->ck_id] = rep->ck_id;
    }
  }
};

CtStorage::CtStorage(std::shared_ptr<CtMemory> memory)
    : std::vector<Value, CtAllocator<Value>>(CtAllocator<Value>(memory)), owner(std::move(memory)) {}
CtStorage::~CtStorage() { owner->forget(this); owner->release_container(); }

CtString::CtString(std::shared_ptr<CtMemory> memory, size_t n)
    : owner(std::move(memory)), size(n) {
  owner->take_string(size);
  try { bytes.reset(new char[size]); }
  catch (...) { owner->release_string(size); throw; }
}
CtString::~CtString() { owner->release_string(size); }

void CtMemory::dispose(CtStorage *storage) noexcept {
  storage->pending_next = pending;
  pending = storage;
  if (draining) return;
  draining = true;
  while (pending) {
    CtStorage *next = pending;
    pending = next->pending_next;
    delete next;
  }
  draining = false;
}

void CtMemory::remember(const std::shared_ptr<CtStorage> &storage) { remember(storage.get()); }
void CtMemory::remember(CtStorage *s) noexcept {
  s->live_prev = nullptr;
  s->live_next = live;
  if (live) live->live_prev = s;
  live = s;
  s->linked = true;
  ++live_count;
}
void CtMemory::forget(CtStorage *s) noexcept {
  if (!s->linked) return;
  if (s->live_prev) s->live_prev->live_next = s->live_next;
  else live = s->live_next;
  if (s->live_next) s->live_next->live_prev = s->live_prev;
  s->linked = false;
  --live_count;
}
void CtMemory::clear_cycles() noexcept {
  std::vector<std::shared_ptr<CtStorage>> all;
  try { all.reserve(live_count); } catch (...) {}
  for (CtStorage *s = live; s; s = s->live_next)
    if (auto storage = s->weak_from_this().lock()) all.push_back(std::move(storage));
  for (auto &storage : all) storage->clear();
  if (arena) arena->clear_cycles(this);
}
File::~File() {
  ag_pop_file(this);
  if (ct_memory) {
    if (ct_memory->arena) ct_memory->arena->release_file_roots(ct_memory.get());
    ct_memory->clear_cycles();
  }
}

std::vector<CtMemory::Holder> CtMemory::holders(bool by_storages, uint64_t request) const {
  std::map<int32_t, Holder> at;
  if (request && where) {
    Holder &h = at[where->offset];
    h.origin = *where;
    h.proc = active && !active->empty() ? active->back() : nullptr;
    if (by_storages) h.storages += request; else h.slots += request;
  }
  for (const CtStorage *s = live; s; s = s->live_next) {
    Holder &h = at[s->origin.offset];
    h.origin = s->origin;
    if (!h.proc) h.proc = s->origin_proc;
    h.slots += s->capacity();
    h.storages++;
    if (s->stand_in) {
      const CtStandIn *stand = static_cast<const CtStandIn *>(s);
      h.slots += stand->slots;
      h.storages += stand->storages;
    }
  }
  std::vector<Holder> out;
  for (auto &[offset, h] : at) out.push_back(h);
  std::stable_sort(out.begin(), out.end(), [by_storages](const Holder &a, const Holder &b) {
    return by_storages ? a.storages > b.storages : a.slots > b.slots;
  });
  if (out.size() > CAPACITY_TOP) out.resize(CAPACITY_TOP);
  return out;
}

void CtMemory::reset_peaks() noexcept {
  if (arena) { arena->reset_peaks(this); return; }
  peak_slots = slots;
  peak_containers = containers;
  string_peak_bytes = string_bytes;
  at_peak.clear();
  at_failure.clear();
  at_peak_slots = 0;
  snapshot_from = 0;
  if (capacity_near(slots, slot_limit)) {
    try { at_peak = holders(false, 0); at_peak_slots = slots; } catch (...) {}
  }
}

uint64_t CtMemory::snapshot_threshold() const {
  uint64_t lo = 0, hi = slot_limit;
  while (lo < hi) { const uint64_t mid = lo + (hi - lo) / 2; if (capacity_near(mid, slot_limit)) hi = mid; else lo = mid + 1; }
  return lo ? lo : 1;
}

bool CtMemory::admits_quietly(uint64_t containers_wanted, uint64_t slots_wanted) const {
  if (!CB_admit(containers, containers_wanted, container_limit) || !CB_admit(slots, slots_wanted, slot_limit)) return false;
  const uint64_t peak = slots + slots_wanted;
  return peak <= peak_slots || peak < (snapshot_from ? snapshot_from : snapshot_threshold());
}

void CtMemory::take_slots(size_t n) {
  if (!CB_admit(slots, n, slot_limit)) {
    try { at_failure = holders(false, n); } catch (...) { at_failure.clear(); }
    throw CtLimit{"value slots", slots + (uint64_t)n, slot_limit};
  }
  slots += n;
  if (slots > peak_slots) {
    peak_slots = slots;
    if (!snapshot_from) snapshot_from = snapshot_threshold();
    if (peak_slots >= snapshot_from) {
      try { at_peak = holders(false, n); at_peak_slots = peak_slots; } catch (...) {}
      snapshot_from = peak_slots + std::max<uint64_t>(slot_limit / 32, 1);
    }
  }
}

void CtMemory::take_string(size_t n) {
  if (!CB_admit(string_bytes, n, CB_string_live_limit())) throw CtStringLimit{};
  string_bytes += n;
  if (string_bytes > string_peak_bytes) string_peak_bytes = string_bytes;
}

void CtMemory::take_container() {
  if (!CB_admit(containers, 1, container_limit)) {
    try { at_failure = holders(true, 1); } catch (...) { at_failure.clear(); }
    throw CtLimit{"arrays and structs", containers + 1, container_limit};
  }
  ++containers;
  if (containers > peak_containers) peak_containers = containers;
}
bool has_call(const Expr *e) {
  if (!e) return false;
  if (e->ck_id > 0) {
    if (const File *f = ag_active_file()) {
      const auto nodes = file_ag_nodes(f);
      if (e->ck_id < nodes.count) {
        thread_local std::vector<int64_t> stk;
        if (stk.size() < (size_t)nodes.count + 16) stk.resize((size_t)nodes.count + 16);
        return EVE_has_call_c(nodes, e->ck_id, {stk.data(), (int64_t)stk.size()});
      }
    }
  }
  if (e->kind == ExprKind::call) return true;
  if (has_call(e->lhs) || has_call(e->rhs) || has_call(e->third)) return true;
  for (const Expr *a : e->args) if (has_call(a)) return true;
  for (const FieldInit &f : e->fields) if (has_call(f.value)) return true;
  return false;
}

static void compute_fallback_scc(const File *file, zvec<int64_t> *scc_reps) {
  if (!file || file->procs.count <= 0) return;
  const size_t n = (size_t)file->procs.count;
  std::unordered_map<const ProcDecl *, size_t> idx_of;
  for (size_t i = 0; i < n; i++) if (file->procs[(int32_t)i]) idx_of[file->procs[(int32_t)i]] = i;
  std::vector<std::vector<size_t>> adj(n);
  for (size_t i = 0; i < n; i++) {
    const ProcDecl *p = file->procs[(int32_t)i];
    if (!p || !p->body) continue;
    std::function<void(const Expr *)> we;
    std::function<void(const Stmt *)> ws;
    we = [&](const Expr *e) {
      if (!e) return;
      if (e->proc) { auto it = idx_of.find(e->proc); if (it != idx_of.end()) adj[i].push_back(it->second); }
      we(e->lhs); we(e->rhs); we(e->third);
      for (const Expr *a : e->args) we(a);
      for (const FieldInit &f : e->fields) we(f.value);
    };
    ws = [&](const Stmt *s) {
      if (!s) return;
      we(s->expr); we(s->expr2); we(s->target);
      for (const Expr *d : s->decreases) we(d);
      for (const ContractClause &inv : s->invariants) we(inv.expr);
      for (const Stmt *c : s->body) ws(c);
      ws(s->then_); ws(s->else_);
      for (const SwitchCase *arm : s->cases) { we(arm->enum_pattern); ws(arm->body); }
    };
    for (const ContractClause &c : p->contracts) we(c.expr);
    for (const Expr *d : p->decreases) we(d);
    ws(p->body);
  }
  std::vector<int32_t> dfn(n, -1), low(n, 0), stk;
  std::vector<uint8_t> on_stk(n, 0);
  int32_t timer = 0;
  std::function<void(size_t)> dfs = [&](size_t u) {
    dfn[u] = low[u] = timer++;
    stk.push_back((int32_t)u);
    on_stk[u] = 1;
    for (size_t v : adj[u]) {
      if (dfn[v] < 0) { dfs(v); low[u] = std::min(low[u], low[v]); }
      else if (on_stk[v]) low[u] = std::min(low[u], dfn[v]);
    }
    if (low[u] == dfn[u]) {
      std::vector<size_t> comp;
      for (;;) {
        size_t w = (size_t)stk.back(); stk.pop_back(); on_stk[w] = 0;
        comp.push_back(w);
        if (w == u) break;
      }
      const int64_t rep_id = file->procs[(int32_t)comp[0]]->ck_id;
      if (rep_id > 0) {
        for (size_t m : comp) {
          const int32_t pid = file->procs[(int32_t)m]->ck_id;
          if (pid > 0 && (size_t)pid < scc_reps->size()) (*scc_reps)[(size_t)pid] = rep_id;
        }
      }
    }
  };
  for (size_t i = 0; i < n; i++) if (dfn[i] < 0) dfs(i);
}

static EvalArena *ensure_eval_arena(File *file) {
  if (!file || !file->ct_memory) return nullptr;
  if (!file->ct_memory->arena) {
    auto a = std::make_shared<EvalArena>();
    coax_default_t_EVM_Mem(&a->evm);
    a->weak_input = file->check_input;
    a->emit_mem = std::make_shared<CtMemory>();
    a->emit_mem->slot_limit = UINT64_MAX;
    a->emit_mem->container_limit = UINT64_MAX;
    const size_t nc = (size_t)std::max<int64_t>(file_ag_node_count(file), 16);
    a->ht = zvec<coax_t_EVM_Holder>(std::max<size_t>(4096, std::min<size_t>(nc * 2, 65536)));
    a->frozen_vals = zvec<coax_t_EVM_Val>(nc + 256);
    a->const_state = zvec<uint8_t>(nc);
    a->struct_defs = zvec<uint8_t>(nc);
    a->slot_resolved = zvec<uint8_t>(nc);
    a->local_slots = zvec<int32_t>(nc);
    a->scc_reps = zvec<int64_t>(nc);
    const auto nodes = file_ag_nodes(file);
    for (int64_t id = 1; id < nodes.count; id++) {
      if (nodes.data[(size_t)id].kind == 24u) a->run_expr_ids.push_back((int32_t)id);
    }
    if (nodes.count > 1) {
      for (int64_t d = nodes.data[1].head; d > 0 && d < nodes.count; d = nodes.data[(size_t)d].next) {
        if (nodes.data[(size_t)d].kind == 75u) a->assert_decl_ids.push_back((int32_t)d);
      }
    }
    if (file->trap_elide) a->refresh_scc(file);
    else compute_fallback_scc(file, &a->scc_reps);
    file->ct_memory->arena = std::move(a);
  }
  EvalArena *a = file->ct_memory->arena.get();
  a->refresh_scc(file);
  a->sync_from_ct_memory(file->ct_memory.get());
  return a;
}

struct EvalScratch {
  zvec<coax_t_EVE_Local> locals = zvec<coax_t_EVE_Local>(65536);
  zvec<coax_t_EVM_Val> old_vals = zvec<coax_t_EVM_Val>(8192);
  zvec<coax_t_EVE_DecVal> dec_vals = zvec<coax_t_EVE_DecVal>(4096);
  zvec<coax_t_AG_Loc> calls = zvec<coax_t_AG_Loc>(128);
  zvec<int64_t> active_procs = zvec<int64_t>(256);
  zvec<coax_t_EVE_OpenCost> open_costs = zvec<coax_t_EVE_OpenCost>(256);
  zvec<coax_t_EVE_CostRow> costs;
  zvec<int64_t> prof_frames = zvec<int64_t>(256);
  zvec<coax_t_EVE_ProfRow> prof_rows;
  zvec<int64_t> executed, committed;
  zvec<coax_t_EVE_OptNote> notes = zvec<coax_t_EVE_OptNote>(4096);
  zvec<uint8_t> text_buf = zvec<uint8_t>(1 << 20);
  zvec<coax_t_EVE_TxLog> tx_logs = zvec<coax_t_EVE_TxLog>(65536);
  zvec<coax_t_EVE_TxSeen> tx_seen = zvec<coax_t_EVE_TxSeen>(65536);
  zvec<coax_t_EVE_TxWork> tx_work = zvec<coax_t_EVE_TxWork>(65536);
  zvec<coax_t_EVE_LentCheck> lent_checks = zvec<coax_t_EVE_LentCheck>(8192);
  zvec<int64_t> ast_stack;
  std::vector<int64_t> workers64;

  coax_t_EVE_State make_state(File *file, EvalArena *a, uint64_t max_steps, uint64_t trav_lim, bool quiet, bool profile) {
    const size_t nc = (size_t)std::max<int64_t>(file_ag_node_count(file), 64);
    const size_t pc = (size_t)std::max<int32_t>(file ? file->procs.count : 0, 0) + 128;
    if (costs.size() < std::max<size_t>(nc, 4096)) costs = zvec<coax_t_EVE_CostRow>(std::max<size_t>(nc, 4096));
    if (prof_rows.size() < pc) prof_rows = zvec<coax_t_EVE_ProfRow>(pc);
    if (executed.size() < pc) executed = zvec<int64_t>(pc);
    if (committed.size() < pc) committed = zvec<int64_t>(pc);
    if (ast_stack.size() < nc + 256) ast_stack = zvec<int64_t>(nc + 256);
    workers64.assign(g_worker_schedule.begin(), g_worker_schedule.end());

    coax_t_EVE_State st{};
    coax_default_t_EVE_State(&st);
    st.mem = {&a->evm, 1};
    st.storages = {a->storages.data(), (int64_t)a->storages.size()};
    st.slots_buf = {a->slots_buf.data(), (int64_t)a->slots_buf.size()};
    st.strs = {a->strs.data(), (int64_t)a->strs.size()};
    st.str_bytes = {a->str_bytes.data(), (int64_t)a->str_bytes.size()};
    st.ht = {a->ht.data(), (int64_t)a->ht.size()};
    st.frozen_vals = {a->frozen_vals.data(), (int64_t)a->frozen_vals.size()};
    st.frozen_count = {&a->frozen_count, 1};
    st.const_state = {a->const_state.data(), (int64_t)a->const_state.size()};
    st.struct_defs = {a->struct_defs.data(), (int64_t)a->struct_defs.size()};
    st.slot_resolved = {a->slot_resolved.data(), (int64_t)a->slot_resolved.size()};
    st.local_slots = {a->local_slots.data(), (int64_t)a->local_slots.size()};
    st.scc_reps = {a->scc_reps.data(), (int64_t)a->scc_reps.size()};
    st.workers = {workers64.data(), (int64_t)workers64.size()};
    st.src_text = {file && file->src ? file->src->text.data() : nullptr, file && file->src ? (int64_t)file->src->text.size() : 0};
    st.locals = {locals.data(), (int64_t)locals.size()};
    st.old_vals = {old_vals.data(), (int64_t)old_vals.size()};
    st.dec_vals = {dec_vals.data(), (int64_t)dec_vals.size()};
    st.calls = {calls.data(), (int64_t)calls.size()};
    st.active_procs = {active_procs.data(), (int64_t)active_procs.size()};
    st.open_costs = {open_costs.data(), (int64_t)open_costs.size()};
    st.costs = {costs.data(), (int64_t)costs.size()};
    st.prof_frames = {prof_frames.data(), (int64_t)prof_frames.size()};
    st.prof_rows = {prof_rows.data(), (int64_t)prof_rows.size()};
    st.executed = {executed.data(), (int64_t)executed.size()};
    st.committed = {committed.data(), (int64_t)committed.size()};
    st.notes = {notes.data(), (int64_t)notes.size()};
    st.text_buf = {text_buf.data(), (int64_t)text_buf.size()};
    st.tx_logs = {tx_logs.data(), (int64_t)tx_logs.size()};
    st.tx_seen = {tx_seen.data(), (int64_t)tx_seen.size()};
    st.tx_work = {tx_work.data(), (int64_t)tx_work.size()};
    st.lent_checks = {lent_checks.data(), (int64_t)lent_checks.size()};
    st.ast_stack = {ast_stack.data(), (int64_t)ast_stack.size()};
    st.max_steps = max_steps;
    st.traversal_limit = trav_lim;
    st.shrink_steps = g_shrink_steps;
    st.no_shrink = g_no_shrink;
    st.opt_notes = g_opt_notes;
    st.lend_mode = lend_mode_env();
    st.eval_workers = g_eval_worker_count;
    st.eval_rev_workers = g_eval_reverse_workers;
    st.quiet = quiet;
    st.profile = profile;
    st.mutant = {g_eval_mutant.kind, g_eval_mutant.node_id, g_eval_mutant.op, g_eval_mutant.proc_id, g_eval_mutant.bits};
    return st;
  }

  std::string slice_str(int64_t off, int64_t len) const {
    if (len <= 0 || off < 0 || (size_t)(off + len) > text_buf.size()) return "";
    return std::string((const char *)text_buf.data() + off, (size_t)len);
  }
};
static void finish_eval_effects(const File *file, const EvalScratch &sc, const coax_t_EVE_State &st) {
  if (st.lend_trap_kind != 0) {
    const SourcePoint at = source_point(file ? file->src : nullptr, ag_loc_to_loc(st.lend_trap_loc));
    fprintf(stderr, "coax: internal error: an argument passed without a copy %s at %s:%d:%d (COAX_LEND_ARGS=check, #13609)\n",
            st.lend_trap_kind == 1 ? "was charged differently from its copy" : "changed while its callee ran",
            at.path.c_str(), at.loc.line, at.loc.col);
    abort();
  }
  if (g_opt_notes && st.note_count > 0 && file && file->src) {
    const auto nodes = file_ag_nodes(file);
    auto nname = [&](int64_t id) -> std::string {
      if (id <= 0 || id >= nodes.count) return "";
      const auto s = nodes.data[(size_t)id].name;
      return s.count > 0 ? std::string(s.data, (size_t)s.count) : std::string();
    };
    for (int64_t i = 0; i < st.note_count && (size_t)i < sc.notes.size(); i++) {
      const auto &nt = sc.notes[(size_t)i];
      const std::string pname = nname(nt.proc_id), tname = nname(nt.twin_id);
      const std::string cname = nt.caller_id > 0 ? nname(nt.caller_id) : pname;
      emit_opt_note(file->src, ag_loc_to_loc(nt.loc), "N0401", "ref-of-run", cname,
                    "compile-time #run delegates '" + pname + "' to #ref_of twin '" + tname + "'");
    }
  }
}

static void print_failure_from_state(const File *file, const EvalScratch &sc, const coax_t_EVE_State &st) {
  const std::string code = sc.slice_str(st.code_off, st.code_len);
  const std::string msg = sc.slice_str(st.msg_off, st.msg_len);
  error_at(file->src, ag_loc_to_loc(st.fail_loc), code.empty() ? "E0400" : code.c_str(), msg);
  for (int64_t i = st.held_depth; i-- > 0;) {
    const SourcePoint at = source_point(file->src, ag_loc_to_loc(st.held_calls.e[i]));
    fprintf(stderr, "  note: compile-time call at %s:%d:%d\n", at.path.c_str(), at.loc.line, at.loc.col);
  }
}

static void close_open_site(EvalScratch &sc, coax_t_EVE_State &st) {
  if (st.site_kind == 0) return;
  for (int64_t i = 0; i < st.cost_count && (size_t)i < sc.costs.size(); i++) {
    auto &r = sc.costs[(size_t)i];
    if (r.key_kind == st.site_kind && r.key_id == st.site_id) {
      const uint64_t ds = st.steps - st.site_steps, dt = st.traversal_work - st.site_trav;
      r.steps += ds - std::min(st.site_inner.steps, ds);
      r.traversal += dt - std::min(st.site_inner.traversal, dt);
      r.calls++;
      break;
    }
  }
  st.site_kind = 0;
  st.site_id = 0;
}

static CapacityDetail cost_detail_from_state(const File *file, EvalScratch &sc, coax_t_EVE_State &st,
                                             bool traversal, std::string *top_what = nullptr, bool *top_copies = nullptr) {
  close_open_site(sc, st);
  CapacityDetail d;
  d.src = file->src;
  d.unit = traversal ? "visits" : "steps";
  std::vector<std::pair<uint64_t, const coax_t_EVE_CostRow *>> rows;
  for (int64_t i = 0; i < st.cost_count && (size_t)i < sc.costs.size(); i++) {
    const auto &r = sc.costs[(size_t)i];
    if (const uint64_t amount = traversal ? r.traversal : r.steps) rows.push_back({amount, &r});
  }
  std::stable_sort(rows.begin(), rows.end(), [](const auto &a, const auto &b) { return a.first > b.first; });
  if (!rows.empty()) {
    if (top_what) *top_what = sc.slice_str(rows[0].second->what_off, rows[0].second->what_len);
    if (top_copies) *top_copies = rows[0].second->copies;
  }
  for (const auto &[amount, r] : rows) {
    const std::string raw = sc.slice_str(r->what_off, r->what_len);
    std::string what = (!raw.empty() && raw[0] == '\'') ? "in " + raw : raw;
    if (r->calls > 1) what += " (" + std::to_string(r->calls) + (r->copies ? " calls" : " times") + ")";
    d.consumers.push_back({what, ag_loc_to_loc(r->loc), true, amount});
    if (d.consumers.size() == CAPACITY_TOP) break;
  }
  return d;
}

static CapacityRefusal steps_capacity_from_state(const File *file, EvalScratch &sc, coax_t_EVE_State &st, bool check, bool own) {
  std::string top;
  CapacityDetail det = cost_detail_from_state(file, sc, st, false, &top, nullptr);
  const uint64_t used = st.steps_exceeded && st.steps_needed > st.steps ? st.steps_needed : st.steps;
  CapacityRefusal r{"compile-time steps", used, st.max_steps, std::move(det)};
  if (check)
    r.detail.fix = (!top.empty() ? "do less work " + std::string(top[0] == '\'' ? "in " : "") + top + ", " : std::string()) +
                   "split the check, or give it a larger budget with " +
                   (own ? "a larger #steps N on the check" : "#steps N on the check (or coax test --steps N for every check)");
  else
    r.detail.fix = (!top.empty() ? "compute " + top + " at run time or load it as data instead of at compile time, or " : std::string()) +
                   "raise the compilation's budget with #run_steps N; in the entry file (or --run-steps N)";
  return r;
}

static CapacityRefusal traversal_capacity_from_state(const File *file, EvalScratch &sc, coax_t_EVE_State &st, bool check) {
  std::string top;
  bool top_copies = false;
  CapacityDetail det = cost_detail_from_state(file, sc, st, true, &top, &top_copies);
  const uint64_t used = st.trav_exceeded ? st.traversal_work + 1 : st.traversal_work;
  CapacityRefusal r{"compile-time traversal work", used, st.traversal_limit, std::move(det)};
  std::string fix;
  if (!top.empty() && top_copies)
    fix = "pass a view, an index or only the fields it needs instead of " + top + " by value";
  else if (!top.empty())
    fix = "copy fewer whole arrays and structs " + std::string(top[0] == '\'' ? "in " : "") + top +
          " (pass a view or an index, assign single fields)";
  else fix = "copy fewer whole arrays and structs (pass a view or an index, assign single fields)";
  r.detail.fix = fix + (check ? "; or split the check (each check has its own traversal budget), or raise its budget with #traversal N on the check (or --traversal N for every check)"
                              : "; or raise the compilation's traversal budget with --traversal N");
  return r;
}

static CapacityDetail storage_detail_from_holders(const File *file, const std::vector<CtMemory::Holder> &holders, bool slots) {
  CapacityDetail d;
  d.src = file->src;
  d.unit = slots ? "slots" : "arrays and structs";
  for (const CtMemory::Holder &h : holders) {
    std::string what = h.storages == 0 ? std::string("requested here")
                       : std::string(h.storages == 1 ? "1 array or struct" : std::to_string(h.storages) + " arrays and structs") + " made here";
    if (h.proc) what += " in '" + to_std(h.proc->name) + "'";
    d.consumers.push_back({what, h.origin, true, slots ? h.slots : h.storages});
  }
  capacity_rank(&d.consumers);
  return d;
}

static std::string storage_fix_str(const CapacityDetail &d, bool slots, bool check) {
  std::string where = "the values";
  if (!d.consumers.empty()) {
    const SourcePoint at = source_point(d.src, d.consumers[0].loc);
    where = "the " + std::string(slots ? "array" : "values") + " made at " + at.path + ":" + std::to_string(at.loc.line);
  }
  if (check) return "make " + where + " smaller, or split the check so fewer values are live at once (each value slot is one array element or field)";
  return "make " + where + " smaller, or build the table at run time (or load it as data) instead of at compile time";
}

static CapacityRefusal storage_capacity_from_state(const File *file, bool slots, uint64_t needed, uint64_t limit, bool check) {
  CapacityRefusal r{slots ? "compile-time value slots" : "compile-time arrays and structs", needed, limit, {}};
  r.detail = storage_detail_from_holders(file, file->ct_memory->at_failure, slots);
  r.detail.fix = storage_fix_str(r.detail, slots, check);
  return r;
}

CapacityDetail check_slot_holders(File *file, const std::vector<CtMemory::Holder> &holders) {
  CapacityDetail d = storage_detail_from_holders(file, holders, true);
  d.fix = storage_fix_str(d, true, true);
  return d;
}

static std::string const_cache_key_for(const File *file, const ConstDecl *root_c, const EvalArena &arena) {
  if (!file || !file->src || !root_c) return "";
  const std::string comp = const_cache_compiler_hash();
  if (comp.empty()) return "";
  std::unordered_set<const void *> visited;
  std::vector<std::pair<int32_t, int32_t>> spans;
  std::vector<std::string> extras;
  bool ok = true;
  const int32_t text_sz = (int32_t)file->src->text.size();
  auto add_span = [&](Loc loc, int32_t end) {
    if (loc.offset < 0 || end <= loc.offset || end > text_sz) { ok = false; return; }
    spans.push_back({loc.offset, end});
  };
  std::function<void(const Expr *)> walk_e;
  std::function<void(const Stmt *)> walk_s;
  std::function<void(const ProcDecl *)> walk_p;
  std::function<void(Type)> walk_t;
  walk_t = [&](Type t) {
    if (!t || !ok || !visited.insert(t).second) return;
    if (t->kind == TypeKind::array || t->kind == TypeKind::view || t->kind == TypeKind::optional) { walk_t(t->elem); return; }
    if (t->kind == TypeKind::result) { walk_t(t->elem); walk_t(t->sum_error); return; }
    if (t->kind == TypeKind::struct_ && t->struct_decl) {
      const StructDecl *d = t->struct_decl;
      if (visited.insert(d).second) {
        if (is_builtin_meta_struct(d)) extras.push_back("meta:" + to_std(d->name));
        else {
          const uint8_t defs = (d->ck_id > 0 && (size_t)d->ck_id < arena.struct_defs.size()) ? arena.struct_defs[(size_t)d->ck_id] : d->defaults;
          if (defs != 2) { ok = false; return; }
          const StructDecl *src_d = d->origin ? d->origin : d;
          add_span(src_d->loc, src_d->end);
        }
        for (const Field &f : d->fields) { walk_t(f.type); walk_e(f.init); }
        for (const ContractClause &inv : d->invariants) walk_e(inv.expr);
      }
      return;
    }
    if (t->kind == TypeKind::enum_ && t->enum_decl) {
      const EnumDecl *d = t->enum_decl;
      if (visited.insert(d).second) { add_span(d->loc, d->end); for (const EnumMember &m : d->members) walk_e(m.value); }
      return;
    }
    if (t->kind == TypeKind::union_ && t->union_decl) {
      const UnionDecl *d = t->union_decl;
      if (visited.insert(d).second) { add_span(d->loc, d->end); for (const UnionVariant &v : d->variants) walk_t(v.type); }
      return;
    }
  };
  walk_p = [&](const ProcDecl *p) {
    if (!p || !ok || !visited.insert(p).second) return;
    const ProcDecl *src_p = p->origin ? p->origin : p;
    add_span(src_p->loc, src_p->end);
    walk_t(p->ret);
    for (const Param &prm : p->params) walk_t(prm.type);
    if (p->ref_of && p->ref_of->target) walk_p(p->ref_of->target);
    for (const ContractClause &c : p->contracts) walk_e(c.expr);
    for (const Expr *dec : p->decreases) walk_e(dec);
    walk_s(p->body);
  };
  walk_e = [&](const Expr *e) {
    if (!e || !ok) return;
    walk_t(e->type);
    if (e->proc) walk_p(e->proc);
    if (e->mutation_proc) walk_p(e->mutation_proc);
    if (e->kind == ExprKind::ident && e->constant) {
      const ConstDecl *dep = e->constant;
      if (visited.insert(dep).second) { add_span(dep->loc, dep->end); walk_t(dep->type); walk_e(dep->expr); }
    }
    walk_e(e->lhs); walk_e(e->rhs); walk_e(e->third);
    for (const Expr *a : e->args) walk_e(a);
    for (const FieldInit &f : e->fields) walk_e(f.value);
  };
  walk_s = [&](const Stmt *s) {
    if (!s || !ok) return;
    walk_t(s->type);
    walk_e(s->expr); walk_e(s->expr2); walk_e(s->target);
    for (const Expr *dec : s->decreases) walk_e(dec);
    for (const ContractClause &inv : s->invariants) walk_e(inv.expr);
    for (const Stmt *ch : s->body) walk_s(ch);
    walk_s(s->then_); walk_s(s->else_);
    for (const SwitchCase *arm : s->cases) { walk_e(arm->enum_pattern); walk_s(arm->body); }
  };
  visited.insert(root_c);
  add_span(root_c->loc, root_c->end);
  walk_t(root_c->type);
  walk_e(root_c->expr);
  if (!ok) return "";
  std::sort(spans.begin(), spans.end());
  spans.erase(std::unique(spans.begin(), spans.end()), spans.end());
  std::vector<std::string> decl_texts;
  decl_texts.reserve(spans.size());
  for (const auto &[lo, hi] : spans) decl_texts.emplace_back(file->src->text.data() + lo, (size_t)(hi - lo));
  std::sort(decl_texts.begin(), decl_texts.end());
  decl_texts.erase(std::unique(decl_texts.begin(), decl_texts.end()), decl_texts.end());
  std::sort(extras.begin(), extras.end());
  std::string payload = "coax.const-cache.v1\n" + comp + "\n" + to_std(root_c->name) + "\n" + type_name(root_c->type) + "\n";
  for (const std::string &ex : extras) payload += ex + "\n";
  for (const std::string &txt : decl_texts) payload += std::to_string(txt.size()) + ":" + txt + "\n";
  return debug_source_hash(payload);
}
bool evaluate(File *file, uint64_t max_steps, uint64_t *used, uint64_t *traversed) {
  EvalArena *arena = ensure_eval_arena(file);
  if (!arena) return false;
  thread_local EvalScratch sc;
  const uint64_t trav_lim = g_traversal_limit ? g_traversal_limit : CB_traversal_limit();
  coax_t_EVE_State st = sc.make_state(file, arena, max_steps, trav_lim, false, false);
  const auto nodes = file_ag_nodes_mut(file);
  const auto types = file_ag_types(file);

  struct Uses {
    File *f;
    EvalArena *a;
    EvalScratch &sc;
    coax_t_EVE_State &st;
    ~Uses() {
      try {
        capacity_use("compile-time call depth", "E0403", (uint64_t)st.peak_calls, 64);
        capacity_use("compile-time dependency depth", "E0403", (uint64_t)st.peak_deps, 64);
        capacity_use("compile-time steps", "E0400", st.steps, st.max_steps,
                     capacity_near(st.steps, st.max_steps) ? steps_capacity_from_state(f, sc, st, false, false).detail : CapacityDetail{});
        capacity_use("compile-time traversal work", "E0400", st.traversal_work, st.traversal_limit,
                     capacity_near(st.traversal_work, st.traversal_limit) ? traversal_capacity_from_state(f, sc, st, false).detail : CapacityDetail{});
        if (const auto &m = f->ct_memory) {
          CapacityDetail slots;
          if (capacity_near(m->peak_slots, m->slot_limit) && m->at_peak_slots == m->peak_slots) {
            slots = storage_detail_from_holders(f, m->at_peak, true);
            slots.fix = storage_fix_str(slots, true, false);
          }
          capacity_use("compile-time value slots", "E0400", m->peak_slots, m->slot_limit, slots);
          capacity_use("compile-time arrays and structs", "E0400", m->peak_containers, m->container_limit);
          capacity_use("compile-time string bytes", "E0400", m->string_peak_bytes, CB_string_live_limit());
        }
      } catch (const std::bad_alloc &) {}
    }
  } uses{file, arena, sc, st};

  auto charge = [&](const void *decl, const char *kind, Str name, Loc loc, auto &&work) {
    DeclCost *cost = g_decl_costs.at(file, decl, kind, name, loc);
    const uint64_t before = st.steps;
    { DeclClock clock{cost ? &cost->eval_seconds : nullptr}; work(); }
    if (cost) cost->eval_steps += st.steps - before;
  };

  for (StructDecl *d : file->structs) {
    if (st.failed) break;
    const StructDecl *o = d->origin ? d->origin : d;
    charge(o, "struct", o->name, o->loc, [&] { EVE_eval_step_c(nodes, types, {&st, 1}, 1, d->ck_id); });
  }
  for (StructDecl *d : file->structs) {
    if (st.failed) break;
    EVE_eval_step_c(nodes, types, {&st, 1}, 2, d->ck_id);
  }
  for (ConstDecl *c : file->constants) {
    if (st.failed) break;
    if (is_untyped(c->type)) {
      EVE_eval_step_c(nodes, types, {&st, 1}, 3, c->ck_id);
      continue;
    }
    charge(c, "constant", c->name, c->loc, [&] {
      const int64_t cid = c->ck_id;
      if (cid > 0 && (size_t)cid < arena->const_state.size() && arena->const_state[(size_t)cid] == 0 &&
          EVE_const_has_run_c({nodes.data, nodes.count}, cid)) {
        const std::string key = const_cache_key_for(file, c, *arena);
        if (!key.empty()) {
          std::string blob;
          if (const_cache_read(key, &blob) && blob.size() >= 64) {
            EVE_eval_step_c(nodes, types, {&st, 1}, 7, 0);
            const uint64_t s_pre = st.steps, t_pre = st.traversal_work;
            if (EVE_cache_load_const_c(nodes, types, {&st, 1}, cid, {(const uint8_t *)blob.data(), (int64_t)blob.size()})) {
              const std::string w = "constant '" + to_std(c->name) + "'";
              if ((size_t)st.cost_count < sc.costs.size() && (size_t)(st.text_pos + (int64_t)w.size()) <= sc.text_buf.size()) {
                memcpy(sc.text_buf.data() + st.text_pos, w.data(), w.size());
                sc.costs[(size_t)st.cost_count++] = {4, cid, st.text_pos, (int64_t)w.size(), loc_to_ag_loc(c->loc), st.steps - s_pre, st.traversal_work - t_pre, 1, false};
                st.text_pos += (int64_t)w.size();
              }
              return;
            }
          }
        }
        const uint64_t s0 = st.steps, t0 = st.traversal_work;
        const uint64_t sl0 = arena->evm.slots, co0 = arena->evm.containers, st0 = arena->evm.string_bytes;
        const uint64_t psl0 = arena->evm.peak_slots, pco0 = arena->evm.peak_containers, pst0 = arena->evm.string_peak_bytes;
        arena->evm.peak_slots = sl0; arena->evm.peak_containers = co0; arena->evm.string_peak_bytes = st0;
        const int64_t pc0 = st.peak_calls, pd0 = st.peak_deps;
        st.peak_calls = 0; st.peak_deps = 0;
        st.nested_const_steps = 0; st.nested_const_trav = 0;
        EVE_eval_step_c(nodes, types, {&st, 1}, 3, cid);
        const uint64_t own_steps = (st.steps - s0) > st.nested_const_steps ? (st.steps - s0) - st.nested_const_steps : 0;
        const uint64_t own_trav = (st.traversal_work - t0) > st.nested_const_trav ? (st.traversal_work - t0) - st.nested_const_trav : 0;
        const uint64_t d_slots = arena->evm.peak_slots > sl0 ? arena->evm.peak_slots - sl0 : 0;
        const uint64_t d_cont = arena->evm.peak_containers > co0 ? arena->evm.peak_containers - co0 : 0;
        const uint64_t d_str = arena->evm.string_peak_bytes > st0 ? arena->evm.string_peak_bytes - st0 : 0;
        const uint64_t d_calls = (uint64_t)st.peak_calls, d_deps = (uint64_t)st.peak_deps;
        arena->evm.peak_slots = std::max(psl0, arena->evm.peak_slots);
        arena->evm.peak_containers = std::max(pco0, arena->evm.peak_containers);
        arena->evm.string_peak_bytes = std::max(pst0, arena->evm.string_peak_bytes);
        st.peak_calls = std::max(pc0, st.peak_calls);
        st.peak_deps = std::max(pd0, st.peak_deps);
        if (!st.failed && !st.overflow && !key.empty() && own_steps >= 200000) {
          const size_t cap = std::max<size_t>(65536, 128 + (size_t)arena->evm.slots * 16 + (size_t)arena->evm.string_bytes);
          std::vector<uint8_t> out_blob(cap);
          const int64_t n = EVE_cache_save_const_c({nodes.data, nodes.count}, types, {&st, 1}, cid,
                                                   own_steps, own_trav, d_slots, d_cont, d_str, d_calls, d_deps,
                                                   {out_blob.data(), (int64_t)out_blob.size()});
          if (n > 0) const_cache_write(key, std::string((const char *)out_blob.data(), (size_t)n));
        }
        return;
      }
      EVE_eval_step_c(nodes, types, {&st, 1}, 3, cid);
    });
  }
  for (int32_t aid : arena->assert_decl_ids) {
    if (st.failed) break;
    EVE_eval_step_c(nodes, types, {&st, 1}, 4, aid);
  }
  for (ProcDecl *p : file->procs) {
    if (st.failed) break;
    const ProcDecl *o = p->origin ? p->origin : p;
    charge(o, "procedure", o->name, o->loc, [&] { EVE_eval_step_c(nodes, types, {&st, 1}, 5, p->ck_id); });
  }
  for (CheckDecl *c : file->checks) {
    if (st.failed) break;
    EVE_eval_step_c(nodes, types, {&st, 1}, 6, c->ck_id);
  }
  if (!st.failed) EVE_eval_step_c(nodes, types, {&st, 1}, 7, 0);

  finish_eval_effects(file, sc, st);
  arena->sync_to_ct_memory(file->ct_memory.get(), file);
  arena->sync_ast_after_eval(file);

  if (st.overflow) {
    error_at(file->src, ag_loc_to_loc(st.current_loc), "E0400", "compile-time allocation failed");
  } else if (st.failed) {
    if (st.held_failure || st.steps_exceeded)
      capacity_refusal(steps_capacity_from_state(file, sc, st, false, false));
    else if (st.limit_kind == 2)
      capacity_refusal(traversal_capacity_from_state(file, sc, st, false));
    else if (st.limit_kind == 4 || st.limit_kind == 5)
      capacity_refusal(storage_capacity_from_state(file, st.limit_kind == 4, st.limit_used, st.limit_max, false));
    print_failure_from_state(file, sc, st);
  }

  if (used) *used = st.steps;
  if (traversed) *traversed = st.traversal_work;
  return !st.failed && !st.overflow;
}
CheckOutcome run_check(File *file, CheckDecl *check, uint64_t max_steps, bool profile) {
  CheckOutcome out;
  EvalArena *arena = ensure_eval_arena(file);
  if (!arena || !check || !check->proc) return out;
  thread_local EvalScratch sc;
  const uint64_t trav_lim = check->traversal ? check->traversal : (g_traversal_limit ? g_traversal_limit : CB_traversal_limit());
  coax_t_EVE_State st = sc.make_state(file, arena, max_steps, trav_lim, true, profile);
  const auto nodes = file_ag_nodes_mut(file);
  const auto types = file_ag_types(file);

  const coax_t_EVE_CheckOut co = EVE_run_check_c(nodes, types, {&st, 1}, check->ck_id);
  finish_eval_effects(file, sc, st);
  arena->sync_to_ct_memory(file->ct_memory.get(), file);
  arena->sync_ast_after_eval(file);

  const CheckInput *inp = file->check_input.get();
  out.passed = co.passed;
  out.cases = co.cases;
  out.steps = co.steps;
  out.budget = co.budget;
  out.over_budget = co.over_budget;
  out.has_seed_info = co.has_seed_info;
  out.fail_seed = co.fail_seed;
  out.fail_case_index = co.fail_case_index;
  out.shrink_probes = co.shrink_probes;

  for (int64_t i = 0; i < co.exec_count && (size_t)i < sc.executed.size(); i++) {
    if (const ProcDecl *p = proc_from_input(inp, sc.executed[(size_t)i])) out.executed.push_back(p);
  }
  for (int64_t i = 0; i < co.comm_count && (size_t)i < sc.committed.size(); i++) {
    if (const ProcDecl *p = proc_from_input(inp, sc.committed[(size_t)i])) out.committed.push_back(p);
  }
  if (profile) {
    for (int64_t i = 0; i < co.prof_count && (size_t)i < sc.prof_rows.size(); i++) {
      const auto &pr = sc.prof_rows[(size_t)i];
      out.profile.push_back({proc_from_input(inp, pr.proc_id), pr.own, pr.total, pr.calls});
    }
  }

  if (co.capacity_exceeded) {
    out.passed = false;
    out.loc = ag_loc_to_loc(st.current_loc);
    out.code = "E0400";
    out.message = "compile-time allocation failed";
    return out;
  }

  if (!out.passed) {
    out.loc = ag_loc_to_loc(co.loc);
    out.code = sc.slice_str(co.code_off, co.code_len);
    out.message = sc.slice_str(co.msg_off, co.msg_len);
    out.counterexample = sc.slice_str(co.cex_off, co.cex_len);
    out.initial_counterexample = sc.slice_str(co.init_cex_off, co.init_cex_len);
    out.reproducer = sc.slice_str(co.repro_off, co.repro_len);
    if (out.over_budget || co.limit_kind == 1)
      out.capacity = std::make_shared<CapacityRefusal>(steps_capacity_from_state(file, sc, st, true, check->steps != 0));
    else if (co.limit_kind == 2)
      out.capacity = std::make_shared<CapacityRefusal>(traversal_capacity_from_state(file, sc, st, true));
    else if (co.limit_kind == 4 || co.limit_kind == 5)
      out.capacity = std::make_shared<CapacityRefusal>(storage_capacity_from_state(file, co.limit_kind == 4, co.limit_used, co.limit_max, true));
  } else {
    try {
      if (capacity_near(st.steps, st.max_steps))
        out.near.push_back({"compile-time steps", steps_capacity_from_state(file, sc, st, true, check->steps != 0)});
      if (capacity_near(st.traversal_work, st.traversal_limit))
        out.near.push_back({"compile-time traversal work", traversal_capacity_from_state(file, sc, st, true)});
    } catch (const std::bad_alloc &) {}
  }
  return out;
}

bool prepare_native_check_domains(File *file, NativeCheckCPlan *plan, uint64_t steps) {
  file->ct_memory->slot_limit = CB_test_slot_limit();
  file->ct_memory->container_limit = CB_test_container_limit();
  file->ct_memory->reset_peaks();
  for (auto &entry : plan->checks) {
    if (entry.declaration_index < 0 || entry.declaration_index >= file->checks.count ||
        file->checks[(int32_t)entry.declaration_index] != entry.check) {
      error_at(file->src, {}, "E0413", "native check plan does not name the original checked declaration");
      return false;
    }
    CheckDecl *check = file->checks[(int32_t)entry.declaration_index];
    if (check->sampled) {
      error_at(file->src, check->loc, "E0413", "sampled #forall check is outside static native-check domain C emission");
      return false;
    }
    EvalArena *arena = ensure_eval_arena(file);
    if (!arena) return false;
    thread_local EvalScratch sc;
    const uint64_t max_s = check->steps ? check->steps : steps;
    const uint64_t trav_lim = check->traversal ? check->traversal : (g_traversal_limit ? g_traversal_limit : CB_traversal_limit());
    coax_t_EVE_State st = sc.make_state(file, arena, max_s, trav_lim, true, false);
    std::vector<uint64_t> enum_words(65536, 0);
    std::vector<coax_t_EVL_FD_Domain> doms((size_t)check->proc->params.count + 8);
    uint64_t total = 1;
    const int64_t dcnt = EVE_prepare_domains_c(file_ag_nodes_mut(file), file_ag_types(file), {&st, 1}, check->ck_id,
                                               {enum_words.data(), (int64_t)enum_words.size()},
                                               {doms.data(), (int64_t)doms.size()}, {&total, 1});
    finish_eval_effects(file, sc, st);
    arena->sync_to_ct_memory(file->ct_memory.get(), file);
    arena->sync_ast_after_eval(file);
    if (st.overflow) {
      error_at(file->src, ag_loc_to_loc(st.current_loc), "E0400", "compile-time allocation failed");
      return false;
    }
    if (dcnt < 0 || st.failed) {
      if (st.failed) {
        if (st.steps_exceeded)
          capacity_refusal(steps_capacity_from_state(file, sc, st, true, check->steps != 0));
        else if (st.limit_kind == 2)
          capacity_refusal(traversal_capacity_from_state(file, sc, st, true));
        else if (st.limit_kind == 4 || st.limit_kind == 5)
          capacity_refusal(storage_capacity_from_state(file, st.limit_kind == 4, st.limit_used, st.limit_max, true));
        print_failure_from_state(file, sc, st);
      }
      return false;
    }
    entry.domains.clear();
    entry.case_count = total;
    for (int64_t i = 0; i < dcnt; i++) {
      const auto &dm = doms[(size_t)i];
      NativeCheckDomain observed;
      observed.kind = dm.kind;
      observed.type = check->proc->params[(int32_t)i].type;
      observed.first = dm.first;
      observed.count = dm.count;
      observed.values.assign(enum_words.begin() + dm.val_off, enum_words.begin() + dm.val_off + dm.val_len);
      if (observed.type->kind == TypeKind::enum_)
        for (const EnumMember &member : observed.type->enum_decl->members) observed.labels.push_back(member.name);
      entry.domains.push_back(std::move(observed));
    }
  }
  return true;
}

bool native_check_domains_quiet(File *file, NativeCheckCEntry *entry, uint64_t steps) {
  CheckDecl *check = const_cast<CheckDecl *>(entry->check);
  if (!check || check->sampled) return false;
  EvalArena *arena = ensure_eval_arena(file);
  if (!arena) return false;
  thread_local EvalScratch sc;
  const uint64_t max_s = check->steps ? check->steps : steps;
  const uint64_t trav_lim = check->traversal ? check->traversal : (g_traversal_limit ? g_traversal_limit : CB_traversal_limit());
  coax_t_EVE_State st = sc.make_state(file, arena, max_s, trav_lim, true, false);
  std::vector<uint64_t> enum_words(65536, 0);
  std::vector<coax_t_EVL_FD_Domain> doms((size_t)check->proc->params.count + 8);
  uint64_t total = 1;
  const int64_t dcnt = EVE_prepare_domains_c(file_ag_nodes_mut(file), file_ag_types(file), {&st, 1}, check->ck_id,
                                             {enum_words.data(), (int64_t)enum_words.size()},
                                             {doms.data(), (int64_t)doms.size()}, {&total, 1});
  finish_eval_effects(file, sc, st);
  arena->sync_to_ct_memory(file->ct_memory.get(), file);
  arena->sync_ast_after_eval(file);
  if (dcnt < 0 || st.failed || st.overflow) return false;
  entry->domains.clear();
  entry->case_count = total;
  for (int64_t i = 0; i < dcnt; i++) {
    const auto &dm = doms[(size_t)i];
    NativeCheckDomain observed;
    observed.kind = dm.kind;
    observed.type = check->proc->params[(int32_t)i].type;
    observed.first = dm.first;
    observed.count = dm.count;
    observed.values.assign(enum_words.begin() + dm.val_off, enum_words.begin() + dm.val_off + dm.val_len);
    if (observed.type->kind == TypeKind::enum_)
      for (const EnumMember &member : observed.type->enum_decl->members) observed.labels.push_back(member.name);
    entry->domains.push_back(std::move(observed));
  }
  return true;
}

int eval_scalar_proc_probe(File *file, const ProcDecl *p, const uint64_t *arg_bits, const bool *arg_is_float,
                           const uint32_t *arg_width, size_t n_args, uint64_t max_steps, bool *out_trap, uint64_t *out_bits) {
  EvalArena *arena = ensure_eval_arena(file);
  if (!arena || !p || p->ck_id <= 0) return 1;
  thread_local EvalScratch sc;
  const uint64_t trav_lim = g_traversal_limit ? g_traversal_limit : CB_traversal_limit();
  coax_t_EVE_State st = sc.make_state(file, arena, max_steps, trav_lim, true, false);
  std::vector<coax_t_EVM_Val> args(n_args);
  for (size_t i = 0; i < n_args; i++) {
    coax_t_EVM_Val v{};
    v.type = p->params[(int32_t)i].type->ck_id;
    if (arg_is_float[i]) {
      if (arg_width[i] == 32) {
        uint32_t u = (uint32_t)arg_bits[i];
        float f = 0;
        memcpy(&f, &u, 4);
        double d = (double)f;
        memcpy(&v.f_bits, &d, 8);
      } else {
        v.f_bits = arg_bits[i];
      }
    } else {
      v.bits = arg_bits[i];
    }
    args[i] = v;
  }
  coax_t_EVM_Val ret_v = EVE_probe_scalar_proc_c(file_ag_nodes_mut(file), file_ag_types(file), {&st, 1},
                                                 p->ck_id, {args.data(), (int64_t)args.size()});
  EVE_test_drop_val_c({&st, 1}, ret_v);
  finish_eval_effects(file, sc, st);
  arena->sync_to_ct_memory(file->ct_memory.get(), file);
  arena->sync_ast_after_eval(file);
  if (st.overflow || (st.failed && sc.slice_str(st.code_off, st.code_len) == "E0400")) return 1;
  *out_trap = st.failed;
  *out_bits = 0;
  if (!st.failed && p->ret != &T_VOID) {
    if (p->ret->kind == TypeKind::floating) {
      if (p->ret->bits == 32) {
        double d = 0;
        memcpy(&d, &ret_v.f_bits, 8);
        float f = (float)d;
        uint32_t u = 0;
        memcpy(&u, &f, 4);
        *out_bits = u;
      } else {
        *out_bits = ret_v.f_bits;
      }
    } else {
      *out_bits = ret_v.bits;
    }
  }
  return 0;
}

}  // namespace coax

namespace coax {
static std::vector<coax_t_AG_Node> vr_sync_nodes(const File *file) {
  if (!file || !file->check_input) return {};
  const auto &base = file->check_input->ag_nodes;
  std::vector<coax_t_AG_Node> out(base.begin(), base.end());
  for (const ProcDecl *p : file->procs)
    if (p && p->check_unit && p->ck_id > 0 && (size_t)p->ck_id < out.size()) out[(size_t)p->ck_id].flags |= 512ull;
  for (size_t id = 1; id < out.size(); id++) {
    coax_t_AG_Node &an = out[id];
    if ((an.kind >= 16u && an.kind <= 39u) || an.kind == 87u) {
      const auto *e = static_cast<const Expr *>(file_ag_object(file, (int64_t)id));
      if (!e) continue;
      const uint32_t ek = e->kind == ExprKind::hole ? 87u : (uint32_t)e->kind + 16u;
      if (ek != an.kind) {
        an.kind = ek;
        an.type = e->type ? e->type->ck_id : 0;
        an.a = e->lhs ? e->lhs->ck_id : 0;
        an.b = e->rhs ? e->rhs->ck_id : 0;
        an.c = e->third ? e->third->ck_id : 0;
        an.head = an.tail = 0;
        an.value = e->int_value;
      }
      an.ct_id = e->ct ? 1 : -1;
    }
  }
  return out;
}
bool plan_native_checks_c(const File *file, const EmitOptions &opts, const char *only,
                          uint32_t verification_abi, NativeCheckCPlan *plan) {
#ifdef COAX_BOOTSTRAP_IMPORTER
  (void)opts; (void)only; (void)verification_abi; (void)plan;
  error_at(file->src, {1, 1, 0}, "E0413", "the bootstrap compiler has no native-check emission policy");
  return false;
#else
  const auto nodes = vr_sync_nodes(file);
  const auto types = file_ag_types(file);
  std::vector<int64_t> fprocs, cids;
  for (const ProcDecl *p : file->procs) fprocs.push_back(p->ck_id);
  for (const CheckDecl *c : file->checks) cids.push_back(c->ck_id);
  const uint32_t profile = (opts.wrapping ? 1u : 0u) | (opts.metal ? 2u : 0u) | (opts.cuda ? 4u : 0u) | (opts.metal_compute ? 8u : 0u);
  const coax_string sel{only ? only : "", only ? (int64_t)strlen(only) : 0};
  const size_t pc = std::max<size_t>(fprocs.size() + cids.size() + 8, 32), cc = std::max<size_t>(cids.size(), 1), nn = nodes.size() + 1, tn = (size_t)types.count + 1;
  for (size_t ec = pc * 4 + 32, sc = pc * 4 + 32, dc = 64, bc = 16384;; ec *= 2, sc *= 2, dc *= 2, bc *= 2) {
    zvec<int64_t> pids(pc), oprocs(pc), ochecks(cc);
    zvec<coax_t_NC_Proc> pfacts(pc), ofacts(pc); zvec<coax_t_NC_Check> cfacts(cc); zvec<coax_t_NC_Edge> edges(ec);
    zvec<coax_t_AG_Loc> hlocs(pc); zvec<coax_t_VRP_HazardSite> sites(sc);
    std::vector<uint8_t> sex(nn), sdf(tn), sinv(tn), pmask(pc), cmask(cc);
    zvec<coax_t_AG_Diag> diags(dc); zvec<uint8_t> bytes(bc);
    const auto r = VRP_plan_checks_c({nodes.data(), (int64_t)nodes.size()}, types, {fprocs.data(), (int64_t)fprocs.size()}, {cids.data(), (int64_t)cids.size()},
        sel, only != nullptr, profile, verification_abi, false, {pids.data(), (int64_t)pc}, {pfacts.data(), (int64_t)pc}, {ofacts.data(), (int64_t)pc},
        {cfacts.data(), (int64_t)cc}, {edges.data(), (int64_t)ec}, {hlocs.data(), (int64_t)pc}, {sites.data(), (int64_t)sc},
        {(bool *)sex.data(), (int64_t)nn}, {(bool *)sdf.data(), (int64_t)tn}, {(bool *)sinv.data(), (int64_t)tn},
        {pmask.data(), (int64_t)pc}, {cmask.data(), (int64_t)cc}, {oprocs.data(), (int64_t)pc}, {ochecks.data(), (int64_t)cc},
        {diags.data(), (int64_t)dc}, {bytes.data(), (int64_t)bc});
    if (r.capacity_exceeded) continue;
    if (!r.ok) {
      for (int64_t i = 0; i < r.diag_count; i++) {
        const auto &d = diags[(size_t)i];
        error_at(file->src, {(int32_t)d.loc.line, (int32_t)d.loc.column, (int32_t)d.loc.offset},
                 std::string(d.code.data, (size_t)d.code.count).c_str(),
                 std::string(d.message.data, (size_t)d.message.count), std::string(d.fix.data, (size_t)d.fix.count));
      }
      if (!g_json_errors && r.summary.count > 0) fwrite(r.summary.data, 1, (size_t)r.summary.count, stderr);
      return false;
    }
    NativeCheckCPlan out;
    out.verification_abi = verification_abi;
    for (int64_t i = 0; i < r.proc_count; i++) out.procedures.push_back((const ProcDecl *)file_ag_object(file, oprocs[(size_t)i]));
    for (int64_t i = 0; i < r.check_count; i++) { int64_t idx = ochecks[(size_t)i]; out.checks.push_back({idx, file->checks[(int32_t)idx]}); }
    *plan = std::move(out);
    return true;
  }
#endif
}
bool emit_native_checks_c(const File *file, const EmitOptions &opts, const char *only, std::string *text) {
  NativeCheckCPlan plan;
  if (!plan_native_checks_c(file, opts, only, 1, &plan)) return false;
  *text = emit_native_checks_c_plan(file, opts, plan);
  return true;
}
}  // namespace coax
#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#include <filesystem>
#include <set>
#include <unordered_map>
#include <unordered_set>

extern char **environ;

namespace coax {
static bool g_require_effect_declarations = true;

struct WarpInfo {
  std::set<const Stmt *> lane_loops, lane_arrays;
  std::map<const Expr *, int64_t> lane_index;
  std::set<const ProcDecl *> warp_kernels;
  std::set<const Expr *> mma_calls;
  std::map<const Stmt *, int64_t> thread_loops, thread_arrays;
  std::map<const Expr *, int64_t> thread_index;
  std::map<const ProcDecl *, int64_t> group_kernels;
  std::map<const ProcDecl *, std::vector<const Stmt *>> shared_arrays;
  std::set<const Stmt *> shared_decls, accumulators;
  std::map<const Expr *, int> apple_calls;
};
WarpInfo g_warp;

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
std::string emit_cuda(const File *file, const EmitOptions &opts) { return emit_gpu_compute(file, opts, false); }
std::string emit_metal_compute(const File *file, const EmitOptions &opts) { return emit_gpu_compute(file, opts, true); }
#else
std::string emit_cuda(const File *, const EmitOptions &) { return ""; }
std::string emit_metal_compute(const File *, const EmitOptions &) { return ""; }
#endif

static const char *STRICT_MATH_SEED =
#include "../bootstrap/strict-math.inc"
;
static const char *TRANSACTION_SEED =
#include "../bootstrap/transaction-runtime.inc"
;
size_t g_instance_c_bytes = 0;

std::string debug_source_hash(const std::string &text) {
  uint8_t out[64];
  if (ECD_debug_source_hash({text.data(), (int64_t)text.size()}, {out, 64}))
    return std::string(reinterpret_cast<const char *>(out), 64);
  return "";
}

static std::string unit_text_sha(const SourceUnit &unit) {
  if (!unit.lexed) return debug_source_hash(unit.text);
  if (unit.lexed->text_sha.empty()) {
    unit.lexed->text_sha = debug_source_hash(unit.text);
    if (!unit.lexed->text_sha.empty()) serve_keep_unit(unit.lexed);
  }
  return unit.lexed->text_sha;
}

static std::string host_c_type(const File *file, Type t) {
  if (!file || !t) return "void";
  for (size_t cap = 128; cap <= (1u << 16); cap *= 2) {
    std::vector<uint8_t> out(cap), sc(cap * 2);
    const int64_t len = ECD_c_type(file_ag_types(file), file_ag_nodes(file), t->ck_id, {out.data(), (int64_t)out.size()}, {sc.data(), (int64_t)sc.size()});
    if (len >= 0) return std::string(reinterpret_cast<const char *>(out.data()), (size_t)len);
  }
  return "void";
}

struct LoweringPolicy { bool wrapping = false, traps = true; };
static bool lowering_sequenced(const File *file, const std::vector<const Expr *> &ops, LoweringPolicy p) {
  std::vector<int64_t> ids;
  ids.reserve(ops.size());
  for (const Expr *e : ops) ids.push_back(e ? e->ck_id : 0);
  return ECB_lowering_sequenced(file_ag_nodes(file), {ids.data(), (int64_t)ids.size()}, p.wrapping, p.traps);
}
static bool lowering_place_first(const File *file, const Expr *target, const Expr *value, LoweringPolicy p) {
  return ECB_lowering_place_first(file_ag_nodes(file), target ? target->ck_id : 0, value ? value->ck_id : 0, p.wrapping, p.traps);
}
static bool lowering_compound_staged(const File *file, const Expr *target, const Expr *value, LoweringPolicy p) {
  return ECB_lowering_compound_staged(file_ag_nodes(file), target ? target->ck_id : 0, value ? value->ck_id : 0, p.wrapping, p.traps);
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

static int64_t flatten_ct_value(const Value &v, std::vector<coax_t_ETY_CtVal> &pool) {
  auto fill = [&](auto &self, size_t slot, const Value &val) -> void {
    coax_t_ETY_CtVal ec{};
    ec.type = val.type ? val.type->ck_id : 0;
    ec.bits = val.bits;
    memcpy(&ec.float_bits, &val.f, 8);
    ec.text = {val.s.data, val.s.count};
    ec.sum_tag = val.sum_tag;
    pool[slot] = ec;
    if (!val.type) return;
    if (val.type->physical || is_sum(val.type)) {
      if (val.agg && !val.agg->empty()) {
        const size_t ch = pool.size();
        pool.emplace_back();
        self(self, ch, (*val.agg)[0]);
        pool[slot].child_off = (int64_t)ch;
        pool[slot].child_count = 1;
      }
    } else if ((val.type->kind == TypeKind::struct_ || val.type->kind == TypeKind::array) && val.agg && !val.agg->empty()) {
      const size_t n = val.agg->size();
      const size_t base = pool.size();
      pool.resize(base + n);
      pool[slot].child_off = (int64_t)base;
      pool[slot].child_count = (int64_t)n;
      for (size_t k = 0; k < n; k++) self(self, base + k, (*val.agg)[k]);
    }
  };
  const size_t root = pool.size();
  pool.emplace_back();
  fill(fill, root, v);
  return (int64_t)root;
}

struct EcdBridgeInput {
  std::string src_norm_abs, sandbox_hdr;
  std::vector<std::string> str_pool;
  std::vector<coax_t_ERT_UnitRange> units;
  std::vector<coax_t_ERT_GenRange> gens;
  std::vector<coax_t_ETY_CtVal> ct_pool;
  std::vector<uint8_t> elide_flags;
  std::vector<int64_t> elided_counts, scc_rep, procs, structs, enums, unions, constants;
  std::vector<coax_t_ECB_RetainedSite> retained_sites;
  coax_t_ECD_Env env{};
};

static bool build_ecd_input(const File *file, const EmitOptions &opts, bool need_shas, bool need_sandbox, EcdBridgeInput *in) {
  if (!file || !file->check_input || !file->src) return false;
  auto &ag_nodes = file->check_input->ag_nodes;
  const auto &objs = file->check_input->objects;
  for (const ProcDecl *p : file->procs) {
    if (p && p->ck_id > 0 && (size_t)p->ck_id < ag_nodes.size()) {
      if (p->check_unit) ag_nodes[(size_t)p->ck_id].flags |= 512ull;
      else ag_nodes[(size_t)p->ck_id].flags &= ~512ull;
    }
  }
  for (size_t id = 1; id < ag_nodes.size() && id < objs.size(); id++) {
    auto &an = ag_nodes[id];
    if (((an.kind >= 16u && an.kind <= 39u) || an.kind == 87u) && objs[id]) {
      const auto *e = static_cast<const Expr *>(objs[id]);
      an.old_index = e->old_index;
      const uint32_t ek = (e->kind == ExprKind::hole) ? 87u : (16u + (uint32_t)e->kind);
      if (an.kind != ek || ek == 16u || ek == 17u || ek == 18u || ek == 19u || ek == 32u || ek == 33u) {
        an.kind = ek;
        if (e->type) an.type = e->type->ck_id;
        an.flags = e->negative ? (an.flags | 4ull) : (an.flags & ~4ull);
        an.flags = e->folded ? (an.flags | 8ull) : (an.flags & ~8ull);
        an.value = e->int_value;
        memcpy(&an.floating, &e->float_value, 8);
        if (e->kind == ExprKind::string_lit) an.name = {e->text.data, e->text.count};
        if (!e->lhs && !e->rhs && !e->third && e->args.count == 0 && e->fields.count == 0)
          an.a = an.b = an.c = an.head = an.tail = 0;
      }
      an.ct_id = (e->kind == ExprKind::ct_value && e->ct) ? flatten_ct_value(*e->ct, in->ct_pool) : -1;
    }
  }
  auto scs = [](const std::string &s) -> coax_string { return {s.data(), (int64_t)s.size()}; };
  in->src_norm_abs = std::filesystem::absolute(file->src->path).lexically_normal().string();
  if (need_sandbox && opts.lock_syscalls && !opts.bpf && !opts.freestanding) {
    std::string sb_stem = std::filesystem::path(file->src->path).stem().string();
    if (sb_stem.empty()) sb_stem = "program";
    in->sandbox_hdr = emit_c_sandbox_header(file, opts, sb_stem, compiler_executable_hash());
  }
  const std::string &stxt = file->src->text;
  in->str_pool.reserve(file->src->units.size() * 2 + file->src->generated.size() * 2);
  auto keep_str = [&](std::string &&s) -> coax_string { in->str_pool.push_back(std::move(s)); return scs(in->str_pool.back()); };
  for (const auto &u : file->src->units) {
    const size_t b = std::min<size_t>(stxt.size(), (size_t)std::max<int32_t>(0, u->begin));
    const size_t e = std::min<size_t>(stxt.size(), (size_t)std::max<int32_t>(0, u->end));
    const int64_t nl = e >= b ? (int64_t)std::count(stxt.begin() + (ptrdiff_t)b, stxt.begin() + (ptrdiff_t)e, '\n') : 0;
    coax_string norm = keep_str(std::filesystem::absolute(u->path).lexically_normal().string());
    coax_string sha = need_shas ? keep_str(unit_text_sha(*u)) : coax_string{nullptr, 0};
    in->units.push_back({scs(u->path), scs(u->canonical), norm, sha, u->begin, u->end, u->first_line, nl, u->check_unit});
  }
  for (const auto &g : file->src->generated) {
    const size_t gs = std::min<size_t>(stxt.size(), (size_t)std::max<int32_t>(0, g.start));
    const size_t ge = std::min<size_t>(stxt.size(), (size_t)std::max<int32_t>(0, g.end));
    const int64_t fl = 1 + (int64_t)std::count(stxt.begin(), stxt.begin() + (ptrdiff_t)gs, '\n');
    const int64_t ll = 1 + (int64_t)std::count(stxt.begin(), stxt.begin() + (ptrdiff_t)ge, '\n');
    SourcePoint pt = source_point(file->src, g.directive);
    const SourceUnit *gu = source_unit_at(file->src, g.directive);
    coax_string ppath = keep_str(std::move(pt.path));
    coax_string pnorm = keep_str(std::filesystem::absolute(std::string(ppath.data, (size_t)ppath.count)).lexically_normal().string());
    in->gens.push_back({g.start, g.end, fl, ll, {g.directive.line, g.directive.col, g.directive.offset},
                        ppath, pt.loc.line, gu != nullptr, gu ? scs(gu->canonical) : coax_string{nullptr, 0}, pnorm});
  }
  const size_t nc = ag_nodes.size();
  in->elide_flags.assign(nc, 0u);
  in->elided_counts.assign(nc, 0);
  in->scc_rep.assign(nc, 0);
  const bool elide_dis = !file->trap_elide || file->trap_elide->codegen_disabled || trap_elide_disabled();
  if (file->trap_elide) {
    const TrapElidePlan &tp = *file->trap_elide;
    for (const Expr *e : tp.elided_exprs) if (e && e->ck_id > 0 && (size_t)e->ck_id < nc) in->elide_flags[(size_t)e->ck_id] |= 1u;
    for (const Stmt *s : tp.elided_assigns) if (s && s->ck_id > 0 && (size_t)s->ck_id < nc) in->elide_flags[(size_t)s->ck_id] |= 2u;
    for (const Stmt *s : tp.proved_asserts) if (s && s->ck_id > 0 && (size_t)s->ck_id < nc) in->elide_flags[(size_t)s->ck_id] |= 4u;
    for (const Stmt *s : tp.proved_while_decreases) if (s && s->ck_id > 0 && (size_t)s->ck_id < nc) in->elide_flags[(size_t)s->ck_id] |= 8u;
    for (const Stmt *s : tp.proved_loop_invariants) if (s && s->ck_id > 0 && (size_t)s->ck_id < nc) in->elide_flags[(size_t)s->ck_id] |= 16u;
    for (const Expr *e : tp.proved_call_decreases) if (e && e->ck_id > 0 && (size_t)e->ck_id < nc) in->elide_flags[(size_t)e->ck_id] |= 32u;
    for (const auto &[p, rep] : tp.scc_rep)
      if (p && rep && p->ck_id > 0 && rep->ck_id > 0 && (size_t)p->ck_id < nc) in->scc_rep[(size_t)p->ck_id] = rep->ck_id;
    for (const auto &[p, ts] : tp.summaries) {
      if (!p || p->ck_id <= 0 || (size_t)p->ck_id >= nc) continue;
      in->elided_counts[(size_t)p->ck_id] = ts.elided_count;
      for (const TrapRetainedSite &rs : ts.retained)
        in->retained_sites.push_back({p->ck_id, {rs.loc.line, rs.loc.col, rs.loc.offset}, rs.in_hot_context, scs(rs.kind), scs(rs.condition)});
    }
  }
  for (const ProcDecl *p : file->procs) if (p && p->ck_id > 0) in->procs.push_back(p->ck_id);
  for (const StructDecl *d : file->structs) if (d && d->ck_id > 0) in->structs.push_back(d->ck_id);
  for (const EnumDecl *d : file->enums) if (d && d->ck_id > 0) in->enums.push_back(d->ck_id);
  for (const UnionDecl *d : file->unions) if (d && d->ck_id > 0) in->unions.push_back(d->ck_id);
  for (const ConstDecl *d : file->constants) if (d && d->ck_id > 0) in->constants.push_back(d->ck_id);
  in->env.opts = {opts.debug_info, opts.wrapping, (int64_t)opts.optimization, opts.library, opts.metal,
                  opts.freestanding, opts.no_float, opts.bpf, opts.lock_syscalls, opts.notes, (int64_t)opts.split, opts.split_unit};
  in->env.src_path = scs(file->src->path);
  in->env.src_norm_abs_path = scs(in->src_norm_abs);
  in->env.bpf_license = file->bpf_license.count ? coax_string{file->bpf_license.data, file->bpf_license.count} : coax_string{"GPL", 3};
  in->env.sandbox_header = scs(in->sandbox_hdr);
  in->env.strict_math_seed = {STRICT_MATH_SEED, (int64_t)strlen(STRICT_MATH_SEED)};
  in->env.transaction_seed = {TRANSACTION_SEED, (int64_t)strlen(TRANSACTION_SEED)};
  in->env.has_contracts = file->has_contracts;
  in->env.elide_disabled = elide_dis;
  in->env.types = file_ag_types_mut(file);
  in->env.nodes = file_ag_nodes_mut(file);
  in->env.units = {in->units.data(), (int64_t)in->units.size()};
  in->env.gens = {in->gens.data(), (int64_t)in->gens.size()};
  in->env.ct_pool = {in->ct_pool.data(), (int64_t)in->ct_pool.size()};
  in->env.elide_flags = {in->elide_flags.data(), (int64_t)in->elide_flags.size()};
  in->env.elided_counts = {in->elided_counts.data(), (int64_t)in->elided_counts.size()};
  in->env.retained_sites = {in->retained_sites.data(), (int64_t)in->retained_sites.size()};
  in->env.scc_rep = {in->scc_rep.data(), (int64_t)in->scc_rep.size()};
  in->env.procs = {in->procs.data(), (int64_t)in->procs.size()};
  in->env.structs = {in->structs.data(), (int64_t)in->structs.size()};
  in->env.enums = {in->enums.data(), (int64_t)in->enums.size()};
  in->env.unions = {in->unions.data(), (int64_t)in->unions.size()};
  in->env.constants = {in->constants.data(), (int64_t)in->constants.size()};
  return true;
}

struct EcdWorkStorage {
  coax_t_ECD_State st{};
  coax_t_ECB_State em_st{};
  zvec<uint8_t> out_bytes, sc_bytes, tmp_bytes, tmp2_bytes, em_out, em_sc, em_pf, em_note, diag_bytes;
  zvec<coax_t_ECB_OptNote> em_notes;
  zvec<coax_t_ERT_Span> em_temps, em_low_spans, span_a;
  zvec<int64_t> em_ct_ids, em_ct_list, em_ct_part, em_ct_local, em_ref_masks, em_unchecked_list;
  zvec<int64_t> em_defers, em_loop_scopes, em_loop_post_inv, em_low_ids, verif_ids, cov_ids;
  zvec<int64_t> int_a, int_b, int_c, int_d, s64_a, s64_b;
  zvec<uint8_t> em_unchecked, bool_a, bool_b, bool_c;
  zvec<coax_t_ECB_TxLocal> em_tx_locals;
  zvec<coax_t_ECB_DeferScope> em_scopes;
  zvec<coax_string> str_a, str_b, str_c, str_d;
  zvec<coax_t_ETY_TxCapItem> tx_cap_items;
  zvec<coax_t_AG_Diag> diags;
  coax_t_ECD_Work view{};

  void init(const File *file, const EcdBridgeInput &in, size_t scale) {
    const size_t nc = (size_t)std::max<int64_t>(64, in.env.nodes.count + 32);
    const size_t tc = (size_t)std::max<int64_t>(64, in.env.types.count + 32);
    const size_t idx_cap = std::max(nc, tc) + 64;
    const size_t list_cap = (std::max({nc, tc, in.ct_pool.size() + 64, (size_t)1024})) * scale;
    const size_t src_sz = (file && file->src) ? file->src->text.size() : 4096;
    const size_t byte_cap = std::max<size_t>(524288, src_sz * 8 + 262144) * scale;
    coax_default_t_ECB_State(&em_st);
    out_bytes.resize(byte_cap); sc_bytes.resize(byte_cap); tmp_bytes.resize(byte_cap);
    tmp2_bytes.resize(std::max<size_t>(1048576, byte_cap));
    em_out.resize(std::max<size_t>(262144, byte_cap / 4));
    em_sc.resize(std::max<size_t>(524288, byte_cap / 2));
    em_pf.resize(std::max<size_t>(65536, byte_cap / 8));
    em_note.resize(std::max<size_t>(16384, 8192 * scale));
    diag_bytes.resize(std::max<size_t>(32768, 16384 * scale));
    em_notes.resize(list_cap); em_temps.resize(list_cap); em_low_spans.resize(list_cap); span_a.resize(list_cap);
    em_ct_ids.resize(idx_cap); em_ct_list.resize(list_cap); em_ct_part.resize(list_cap); em_ct_local.resize(list_cap);
    em_ref_masks.resize(idx_cap); em_unchecked.resize(idx_cap); em_unchecked_list.resize(list_cap);
    em_tx_locals.resize(list_cap); em_scopes.resize(list_cap); em_defers.resize(list_cap);
    em_loop_scopes.resize(list_cap); em_loop_post_inv.resize(list_cap); em_low_ids.resize(list_cap);
    verif_ids.resize(idx_cap); cov_ids.resize(std::max(idx_cap, list_cap));
    bool_a.resize(idx_cap); bool_b.resize(idx_cap); bool_c.resize(idx_cap);
    int_a.resize(std::max(idx_cap, list_cap)); int_b.resize(std::max(idx_cap, list_cap));
    int_c.resize(std::max(idx_cap, list_cap)); int_d.resize(std::max(idx_cap, list_cap));
    s64_a.resize(idx_cap); s64_b.resize(idx_cap);
    str_a.resize(list_cap); str_b.resize(list_cap); str_c.resize(list_cap); str_d.resize(list_cap);
    tx_cap_items.resize(list_cap); diags.resize(std::max<size_t>(256, 256 * scale));
    auto vb = [](zvec<uint8_t> &v) -> coax_v_bool { return {reinterpret_cast<bool *>(v.data()), (int64_t)v.size()}; };
    view = {
        {&st, 1}, {&em_st, 1},
        {out_bytes.data(), (int64_t)out_bytes.size()}, {sc_bytes.data(), (int64_t)sc_bytes.size()},
        {tmp_bytes.data(), (int64_t)tmp_bytes.size()}, {tmp2_bytes.data(), (int64_t)tmp2_bytes.size()},
        {em_out.data(), (int64_t)em_out.size()}, {em_sc.data(), (int64_t)em_sc.size()},
        {em_pf.data(), (int64_t)em_pf.size()}, {em_note.data(), (int64_t)em_note.size()},
        {em_notes.data(), (int64_t)em_notes.size()}, {em_temps.data(), (int64_t)em_temps.size()},
        {em_ct_ids.data(), (int64_t)em_ct_ids.size()}, {em_ct_list.data(), (int64_t)em_ct_list.size()},
        {em_ct_part.data(), (int64_t)em_ct_part.size()}, {em_ct_local.data(), (int64_t)em_ct_local.size()},
        {em_ref_masks.data(), (int64_t)em_ref_masks.size()}, vb(em_unchecked),
        {em_unchecked_list.data(), (int64_t)em_unchecked_list.size()},
        {em_tx_locals.data(), (int64_t)em_tx_locals.size()}, {em_scopes.data(), (int64_t)em_scopes.size()},
        {em_defers.data(), (int64_t)em_defers.size()}, {em_loop_scopes.data(), (int64_t)em_loop_scopes.size()},
        {em_loop_post_inv.data(), (int64_t)em_loop_post_inv.size()},
        {em_low_ids.data(), (int64_t)em_low_ids.size()}, {em_low_spans.data(), (int64_t)em_low_spans.size()},
        {verif_ids.data(), (int64_t)verif_ids.size()}, {cov_ids.data(), (int64_t)cov_ids.size()},
        vb(bool_a), vb(bool_b), vb(bool_c),
        {int_a.data(), (int64_t)int_a.size()}, {int_b.data(), (int64_t)int_b.size()},
        {int_c.data(), (int64_t)int_c.size()}, {int_d.data(), (int64_t)int_d.size()},
        {s64_a.data(), (int64_t)s64_a.size()}, {s64_b.data(), (int64_t)s64_b.size()},
        {str_a.data(), (int64_t)str_a.size()}, {str_b.data(), (int64_t)str_b.size()},
        {str_c.data(), (int64_t)str_c.size()}, {str_d.data(), (int64_t)str_d.size()},
        {span_a.data(), (int64_t)span_a.size()}, {tx_cap_items.data(), (int64_t)tx_cap_items.size()},
        {diag_bytes.data(), (int64_t)diag_bytes.size()}, {diags.data(), (int64_t)diags.size()},
    };
  }
};

static void emit_ecd_diags(const Source *src, const EcdWorkStorage &ws) {
  for (int64_t i = 0; i < ws.st.diag_count && (size_t)i < ws.diags.size(); i++) {
    const auto &d = ws.diags[(size_t)i];
    const std::string code(d.code.data ? d.code.data : "", (size_t)d.code.count);
    const std::string msg(d.message.data ? d.message.data : "", (size_t)d.message.count);
    const std::string fix(d.fix.data ? d.fix.data : "", (size_t)d.fix.count);
    const Loc loc{(int32_t)d.loc.line, (int32_t)d.loc.column, (int32_t)d.loc.offset};
    if (d.has_cause)
      error_after(src, loc, code.c_str(), msg, fix, src, {(int32_t)d.cause_loc.line, (int32_t)d.cause_loc.column, (int32_t)d.cause_loc.offset});
    else
      error_at(src, loc, code.c_str(), msg, fix);
  }
}

static void emit_ecd_notes(const Source *src, const EcdWorkStorage &ws, int64_t note_count) {
  if (!src || note_count <= 0) return;
  const char *nb = reinterpret_cast<const char *>(ws.em_note.data());
  for (int64_t i = 0; i < note_count && (size_t)i < ws.em_notes.size(); i++) {
    const auto &n = ws.em_notes[(size_t)i];
    emit_opt_note(src, {(int32_t)n.loc.line, (int32_t)n.loc.column, (int32_t)n.loc.offset},
                  std::string(nb + n.code.off, (size_t)n.code.len).c_str(),
                  std::string(nb + n.pass.off, (size_t)n.pass.len).c_str(),
                  std::string(nb + n.proc_name.off, (size_t)n.proc_name.len),
                  std::string(nb + n.reason.off, (size_t)n.reason.len));
  }
}

bool inline_notes(File *file) {
  EmitOptions opts{};
  EcdBridgeInput in;
  if (!build_ecd_input(file, opts, false, false, &in)) return false;
  for (size_t scale = 1; scale <= 64; scale *= 2) {
    EcdWorkStorage ws; ws.init(file, in, scale);
    const bool ok = ECD_inline_notes(in.env, ws.view);
    if (!ws.st.overflow) { emit_ecd_diags(file->src, ws); return ok; }
  }
  return false;
}

bool check_unit_calls(File *file) {
  EmitOptions opts{};
  EcdBridgeInput in;
  if (!build_ecd_input(file, opts, false, false, &in)) return false;
  for (size_t scale = 1; scale <= 64; scale *= 2) {
    EcdWorkStorage ws; ws.init(file, in, scale);
    zvec<int64_t> call_procs(std::max<size_t>(256, (size_t)in.env.nodes.count * 2 * scale));
    zvec<int64_t> call_exprs(call_procs.size());
    const bool ok = ECD_check_unit_calls(in.env, ws.view, {call_procs.data(), (int64_t)call_procs.size()}, {call_exprs.data(), (int64_t)call_exprs.size()});
    if (!ws.st.overflow) {
      for (ProcDecl *p : file->procs)
        if (p && p->ck_id > 0 && p->ck_id < in.env.nodes.count)
          p->check_unit = (in.env.nodes.data[p->ck_id].flags & 512ull) != 0;
      emit_ecd_diags(file->src, ws);
      return ok;
    }
  }
  return false;
}

bool freestanding_admit(const File *file, const EmitOptions &opts) {
  EcdBridgeInput in;
  if (!build_ecd_input(file, opts, false, false, &in)) return false;
  for (size_t scale = 1; scale <= 64; scale *= 2) {
    EcdWorkStorage ws; ws.init(file, in, scale);
    const bool ok = ECD_freestanding_admit(in.env, ws.view);
    if (!ws.st.overflow) { emit_ecd_diags(file->src, ws); return ok; }
  }
  return false;
}

bool bpf_admit(const File *file, const EmitOptions &opts) {
  EcdBridgeInput in;
  if (!build_ecd_input(file, opts, false, false, &in)) return false;
  for (size_t scale = 1; scale <= 64; scale *= 2) {
    EcdWorkStorage ws; ws.init(file, in, scale);
    zvec<int64_t> edge_callees(std::max<size_t>(256, (size_t)in.env.nodes.count * 2 * scale));
    zvec<coax_t_AG_Loc> edge_locs(edge_callees.size());
    const bool ok = ECD_bpf_admit(in.env, ws.view, {edge_callees.data(), (int64_t)edge_callees.size()}, {edge_locs.data(), (int64_t)edge_locs.size()});
    if (!ws.st.overflow) { emit_ecd_diags(file->src, ws); return ok; }
  }
  return false;
}

std::string emit_header(const File *file) {
  EmitOptions opts{};
  EcdBridgeInput in;
  if (!build_ecd_input(file, opts, false, false, &in)) return {};
  for (size_t scale = 1; scale <= 64; scale *= 2) {
    EcdWorkStorage ws; ws.init(file, in, scale);
    const auto sp = ECD_emit_header(in.env, ws.view);
    if (!ws.st.overflow && sp.len >= 0)
      return std::string(reinterpret_cast<const char *>(ws.out_bytes.data()) + sp.off, (size_t)sp.len);
  }
  return {};
}

std::string layout_report(const File *file) {
  EmitOptions opts{};
  EcdBridgeInput in;
  if (!build_ecd_input(file, opts, false, false, &in)) return {};
  for (size_t scale = 1; scale <= 64; scale *= 2) {
    EcdWorkStorage ws; ws.init(file, in, scale);
    const auto sp = ECD_layout_report(in.env, ws.view);
    if (!ws.st.overflow && sp.len >= 0)
      return std::string(reinterpret_cast<const char *>(ws.out_bytes.data()) + sp.off, (size_t)sp.len);
  }
  return {};
}

std::string emit_debug_map(const File *file) {
  EmitOptions opts{};
  EcdBridgeInput in;
  if (!build_ecd_input(file, opts, true, false, &in)) return {};
  for (size_t scale = 1; scale <= 64; scale *= 2) {
    EcdWorkStorage ws; ws.init(file, in, scale);
    const auto sp = ECD_emit_debug_map(in.env, ws.view);
    if (!ws.st.overflow && sp.len >= 0)
      return std::string(reinterpret_cast<const char *>(ws.out_bytes.data()) + sp.off, (size_t)sp.len);
  }
  return {};
}

std::string emit_c(const File *file, const EmitOptions &opts) {
  if (opts.cuda) return emit_cuda(file, opts);
  if (opts.metal_compute) return emit_metal_compute(file, opts);
  EcdBridgeInput in;
  if (!build_ecd_input(file, opts, false, true, &in)) return {};
  for (size_t scale = 1; scale <= 64; scale *= 2) {
    EcdWorkStorage ws; ws.init(file, in, scale);
    zvec<int64_t> proc_c_bytes((size_t)in.env.nodes.count + 1);
    const auto res = ECD_emit_c(in.env, ws.view, {proc_c_bytes.data(), (int64_t)proc_c_bytes.size()});
    if (res.ok && !ws.st.overflow) {
      g_instance_c_bytes = (size_t)res.instance_c_bytes;
      if (g_timings.on()) {
        for (size_t oid = 1; oid < proc_c_bytes.size(); oid++) {
          if (proc_c_bytes[oid] <= 0) continue;
          if (const auto *o = static_cast<const ProcDecl *>(file_ag_object(file, (int64_t)oid)))
            if (DeclCost *cost = g_decl_costs.at(file, o, "procedure", o->name, o->loc))
              cost->c_bytes += (uint64_t)proc_c_bytes[oid];
        }
      }
      emit_ecd_notes(file->src, ws, res.note_count);
      return std::string(reinterpret_cast<const char *>(ws.out_bytes.data()) + res.c_src.off, (size_t)res.c_src.len);
    }
  }
  return {};
}

struct MarshaledCheckPlan {
  std::vector<int64_t> plan_procs;
  std::vector<coax_t_ECD_CheckEntry> checks;
  std::vector<coax_t_ECD_CheckDomain> domains;
  std::vector<uint64_t> enum_vals;
  std::vector<coax_string> enum_labels;
};
static void marshal_check_plan(const NativeCheckCPlan &plan, MarshaledCheckPlan *mp) {
  mp->plan_procs.reserve(plan.procedures.size());
  for (const ProcDecl *p : plan.procedures) mp->plan_procs.push_back(p ? p->ck_id : 0);
  mp->checks.reserve(plan.checks.size());
  for (const NativeCheckCEntry &ce : plan.checks) {
    const int64_t dstart = (int64_t)mp->domains.size();
    for (const NativeCheckDomain &dm : ce.domains) {
      const int64_t vstart = (int64_t)mp->enum_vals.size();
      for (size_t k = 0; k < dm.values.size(); k++) {
        mp->enum_vals.push_back(dm.values[k]);
        mp->enum_labels.push_back({dm.labels[k].data, dm.labels[k].count});
      }
      mp->domains.push_back({dm.type ? dm.type->ck_id : 0, (int64_t)dm.kind, dm.first, dm.count, vstart, (int64_t)dm.values.size()});
    }
    mp->checks.push_back({ce.check ? ce.check->ck_id : 0, ce.declaration_index, ce.case_count, dstart, (int64_t)ce.domains.size()});
  }
}

std::string emit_native_checks_c_plan(const File *file, const EmitOptions &opts, const NativeCheckCPlan &plan) {
  EcdBridgeInput in;
  if (!build_ecd_input(file, opts, false, false, &in)) return {};
  MarshaledCheckPlan mp;
  marshal_check_plan(plan, &mp);
  for (size_t scale = 1; scale <= 64; scale *= 2) {
    EcdWorkStorage ws; ws.init(file, in, scale);
    const auto res = ECD_emit_native_checks_c_plan(
        in.env, ws.view, (int64_t)plan.verification_abi,
        {mp.plan_procs.data(), (int64_t)mp.plan_procs.size()},
        {mp.checks.data(), (int64_t)mp.checks.size()},
        {mp.domains.data(), (int64_t)mp.domains.size()},
        {mp.enum_vals.data(), (int64_t)mp.enum_vals.size()},
        {mp.enum_labels.data(), (int64_t)mp.enum_labels.size()});
    if (res.ok && !ws.st.overflow) {
      g_instance_c_bytes = (size_t)res.instance_c_bytes;
      return std::string(reinterpret_cast<const char *>(ws.out_bytes.data()) + res.c_src.off, (size_t)res.c_src.len);
    }
  }
  return {};
}

std::vector<std::string> emit_check_binary_c(const File *file, const EmitOptions &opts, const NativeCheckCPlan &plan, size_t parts, NativeMutantPlan *mutants) {
  EcdBridgeInput in;
  if (!build_ecd_input(file, opts, false, false, &in)) return {};
  MarshaledCheckPlan mp;
  marshal_check_plan(plan, &mp);
  std::vector<coax_t_ECB_MutSite> msites;
  std::vector<int64_t> mut_expr_idx((size_t)in.env.nodes.count + 1, -1);
  if (mutants) {
    msites.reserve(mutants->sites.size());
    for (size_t i = 0; i < mutants->sites.size(); i++) {
      const NativeMutantSite &s = mutants->sites[i];
      coax_t_ECB_MutSite ms{};
      ms.id = s.id;
      ms.kind = s.kind;
      if (s.kind == 1 && s.expr) {
        ms.node_id = s.expr->ck_id;
        const ProcDecl *orig_proc = s.expr->proc;
        s.apply();
        ms.alt_proc = (s.expr->proc && s.expr->proc != orig_proc) ? s.expr->proc->ck_id : 0;
        ms.alt_op = (uint32_t)s.expr->op;
        ms.alt_val = s.expr->int_value;
        s.undo();
        if (ms.node_id > 0 && (size_t)ms.node_id < mut_expr_idx.size() && mut_expr_idx[(size_t)ms.node_id] < 0)
          mut_expr_idx[(size_t)ms.node_id] = (int64_t)i;
      } else if (s.stmt) {
        ms.node_id = s.stmt->ck_id;
        if (s.kind == 4) { s.apply(); ms.alt_op = (uint32_t)s.stmt->op; s.undo(); }
      }
      msites.push_back(ms);
    }
  }
  for (size_t scale = 1; scale <= 64; scale *= 2) {
    EcdWorkStorage ws; ws.init(file, in, scale);
    std::vector<uint8_t> mut_emitted(mutants ? mutants->sites.size() : 0, 0u);
    std::vector<coax_t_ERT_Span> part_spans(std::max<size_t>(16, parts * 2 + 8));
    const auto res = ECD_emit_check_binary_c(
        in.env, ws.view, (int64_t)parts, mutants != nullptr,
        {msites.data(), (int64_t)msites.size()},
        {mut_emitted.data(), (int64_t)mut_emitted.size()},
        {mut_expr_idx.data(), (int64_t)mut_expr_idx.size()},
        {mp.plan_procs.data(), (int64_t)mp.plan_procs.size()},
        {mp.checks.data(), (int64_t)mp.checks.size()},
        {mp.domains.data(), (int64_t)mp.domains.size()},
        {mp.enum_vals.data(), (int64_t)mp.enum_vals.size()},
        {mp.enum_labels.data(), (int64_t)mp.enum_labels.size()},
        {part_spans.data(), (int64_t)part_spans.size()});
    if (res.ok && !ws.st.overflow) {
      g_instance_c_bytes = (size_t)res.instance_c_bytes;
      if (mutants) mutants->emitted = std::move(mut_emitted);
      std::vector<std::string> out;
      out.reserve((size_t)res.part_count);
      const char *ob = reinterpret_cast<const char *>(ws.out_bytes.data());
      for (int64_t i = 0; i < res.part_count; i++)
        out.emplace_back(ob + part_spans[(size_t)i].off, (size_t)part_spans[(size_t)i].len);
      return out;
    }
  }
  return {};
}

static StackCPlan emit_c_for_stack(const File *file, const EmitOptions &in_opts, const std::unordered_set<const ProcDecl *> &root_procs) {
  EmitOptions opts = in_opts;
  opts.split = 0; opts.cuda = false; opts.metal = false; opts.metal_compute = false;
  EcdBridgeInput in;
  StackCPlan plan;
  if (!build_ecd_input(file, opts, false, false, &in)) return plan;
  std::vector<int64_t> roots;
  roots.reserve(root_procs.size());
  for (const ProcDecl *r : root_procs) if (r && r->ck_id > 0) roots.push_back(r->ck_id);
  for (size_t scale = 1; scale <= 64; scale *= 2) {
    EcdWorkStorage ws; ws.init(file, in, scale);
    zvec<coax_t_ECD_StackProcOut> p_out(std::max<size_t>(64, in.procs.size() + 16));
    zvec<coax_t_ERT_Span> hc_out(std::max<size_t>(512, in.procs.size() * 8 * scale));
    zvec<coax_t_ERT_HelperEdge> ed_out(std::max<size_t>(1024, 1024 * scale));
    const auto res = ECD_emit_c_for_stack(
        in.env, ws.view, {roots.data(), (int64_t)roots.size()},
        {p_out.data(), (int64_t)p_out.size()},
        {hc_out.data(), (int64_t)hc_out.size()},
        {ed_out.data(), (int64_t)ed_out.size()});
    if (res.ok && !ws.st.overflow) {
      const char *ob = reinterpret_cast<const char *>(ws.out_bytes.data());
      const char *sb = reinterpret_cast<const char *>(ws.sc_bytes.data());
      plan.c_source.assign(ob + res.c_src.off, (size_t)res.c_src.len);
      plan.has_c_main_wrapper = res.has_c_main_wrapper;
      plan.main_body_symbol.assign(sb + res.main_body_sym.off, (size_t)res.main_body_sym.len);
      plan.procs.reserve((size_t)res.proc_count);
      for (int64_t i = 0; i < res.proc_count; i++) {
        const auto &po = p_out[(size_t)i];
        StackProcCInfo info;
        info.proc = static_cast<const ProcDecl *>(file_ag_object(file, po.pid));
        info.c_symbol.assign(sb + po.c_sym.off, (size_t)po.c_sym.len);
        info.wrapper_c_symbol.assign(sb + po.wrap_sym.off, (size_t)po.wrap_sym.len);
        for (int64_t k = 0; k < po.call_count; k++) {
          const auto &sp = hc_out[(size_t)(po.call_start + k)];
          info.helper_calls.emplace_back(sb + sp.off, (size_t)sp.len);
        }
        plan.procs.push_back(std::move(info));
      }
      for (int64_t i = 0; i < res.edge_count; i++) {
        const auto &ed = ed_out[(size_t)i];
        plan.runtime_helper_edges[std::string(ed.def_sym.data, (size_t)ed.def_sym.count)].emplace_back(ed.callee_sym.data, (size_t)ed.callee_sym.count);
      }
      return plan;
    }
  }
  return plan;
}

#ifdef COAX_BOOTSTRAP_IMPORTER
static bool effect_contracts(const File *, const EmitOptions &) { return true; }
static bool script_profile(const File *) { return true; }
static bool script_report(const File *, bool, std::string *) {
  fprintf(stderr, "coax: realm scripts are unavailable in the bootstrap compiler\n");
  return false;
}
static bool effects_report(const Source *, const File *, const EmitOptions &, const std::string &, std::string *) {
  fprintf(stderr, "coax: effects inventory is unavailable in the bootstrap compiler\n");
  return false;
}
static bool trust_report(const Source *, const File *, const EmitOptions &, const std::string &, const std::string &, std::string *) {
  fprintf(stderr, "coax: trust manifest is unavailable in the bootstrap compiler\n");
  return false;
}
bool stack_admit(const File *, const EmitOptions &) { return true; }
static bool stack_bound_verify(const Source *, const File *, const EmitOptions &) { return true; }
static bool stack_report(const Source *, const File *, const EmitOptions &, const std::string &, const std::string &, std::string *) {
  fprintf(stderr, "coax: stack report is unavailable in the bootstrap compiler\n");
  return false;
}
bool sandbox_admit(const File *, const EmitOptions &) { return true; }
std::string emit_c_sandbox_header(const File *, const EmitOptions &, const std::string &, const std::string &) { return {}; }
bool emit_sandbox_files(const Source *, const File *, const EmitOptions &, const std::string &, const std::string &) { return false; }
static bool eff_freestanding_admit(const File *file, const EmitOptions &opts) { return freestanding_admit(file, opts); }
static bool eff_bpf_admit(const File *file, const EmitOptions &opts) { return bpf_admit(file, opts); }
#else
static_assert(sizeof(bool) == 1, "Coax []bool C ABI requires 1-byte bool");

static inline coax_string pass_cstr(const std::string &s) { return {s.data(), (int64_t)s.size()}; }
static inline coax_rv_bool pass_rv_bool(const std::vector<uint8_t> &v) { return {reinterpret_cast<const bool *>(v.data()), (int64_t)v.size()}; }
static inline coax_v_bool pass_v_bool(std::vector<uint8_t> &v) { return {reinterpret_cast<bool *>(v.data()), (int64_t)v.size()}; }

struct PassInput {
  coax_rv_t_AG_Type types{};
  coax_rv_t_AG_Node nodes{};
  std::vector<coax_t_AG_Unit> units;
  std::vector<int64_t> first_lines;
  std::vector<coax_t_AG_Loc> script_locs;
  std::vector<uint8_t> sbe_unit_flags;
  std::vector<coax_string> unit_texts;
  std::vector<std::string> sha_storage;
  std::vector<coax_string> unit_shas;
  std::vector<coax_t_CNP_GenRegion> gens;
  std::vector<int64_t> file_procs, generic_procs, check_ids;
  std::vector<int64_t> struct_ids, union_ids, const_ids;
  std::vector<uint8_t> notrap_flags;
  bool has_trap_plan = false;
};

struct PassFacts {
  coax_t_EFF_FactsCounts counts{};
  std::vector<coax_t_EFF_ProcEntry> procs;
  std::vector<coax_t_EF_Edge> edges;
  std::vector<coax_t_AG_Loc> edge_locs;
  std::vector<coax_t_EF_Site> sites;
  std::vector<coax_t_AG_Loc> site_locs;
};

static bool build_pass_input(const File *file, bool need_shas, PassInput *out) {
  if (!file || !file->check_input || !file->src) return false;
  auto &ag_nodes = file->check_input->ag_nodes;
  const auto &objs = file->check_input->objects;
  for (const ProcDecl *p : file->procs) {
    if (p && p->check_unit && p->ck_id > 0 && (size_t)p->ck_id < ag_nodes.size()) ag_nodes[(size_t)p->ck_id].flags |= 512ull;
  }
  for (size_t id = 1; id < ag_nodes.size() && id < objs.size(); id++) {
    const uint32_t k = ag_nodes[id].kind;
    if (k >= 16u && k <= 39u && k != 33u && objs[id] && static_cast<const Expr *>(objs[id])->kind == ExprKind::ct_value)
      ag_nodes[id].kind = 33u;
  }
  out->types = file_ag_types(file);
  out->nodes = file_ag_nodes(file);
  const auto &us = file->src->units;
  int32_t cap_uidx = -1;
  for (size_t u = 0; u < us.size(); u++) {
    if (us[u]->module == "coax.sys.capabilities") { cap_uidx = (int32_t)u; break; }
  }
  out->units.reserve(us.size());
  out->first_lines.reserve(us.size());
  out->script_locs.reserve(us.size());
  out->sbe_unit_flags.reserve(us.size());
  out->unit_texts.reserve(us.size());
  if (need_shas) out->sha_storage.reserve(us.size());
  for (size_t u = 0; u < us.size(); u++) {
    const SourceUnit &su = *us[u];
    const bool is_bnd = u < file->unit_boundary.size() && file->unit_boundary[u] != 0;
    const bool is_sbs = u < file->unit_sandbox_strict.size() && file->unit_sandbox_strict[u] != 0;
    bool loads_cap = false;
    if (cap_uidx >= 0) {
      if (u == 0) loads_cap = true;
      for (int32_t tgt : su.loads) if (tgt == cap_uidx) loads_cap = true;
      for (const auto &al : su.aliases) if (al.target == cap_uidx) loads_cap = true;
    }
    out->sbe_unit_flags.push_back((uint8_t)((is_bnd ? 1u : 0u) | (is_sbs ? 2u : 0u) | (loads_cap ? 4u : 0u)));
    coax_t_AG_Unit au{};
    au.path = pass_cstr(su.path);
    au.canonical = pass_cstr(su.canonical);
    au.module_name = pass_cstr(su.module);
    au.begin = su.begin;
    au.end_offset = su.end;
    au.authority = su.authority;
    au.check_unit = su.check_unit;
    au.boundary = is_bnd;
    au.sandbox_strict = is_sbs;
    au.script_mode = su.script;
    au.script_name = pass_cstr(su.script_name);
    out->units.push_back(au);
    out->first_lines.push_back(su.first_line);
    out->script_locs.push_back({su.first_line + su.script_at.line - 1, su.script_at.col, su.begin + su.script_at.offset});
    out->unit_texts.push_back(pass_cstr(su.text));
    if (need_shas) out->sha_storage.push_back(unit_text_sha(su));
  }
  if (need_shas) {
    out->unit_shas.reserve(out->sha_storage.size());
    for (const std::string &sh : out->sha_storage) out->unit_shas.push_back(pass_cstr(sh));
  }
  for (const GeneratedRegion &g : file->src->generated)
    out->gens.push_back({g.start, g.end, {g.directive.line, g.directive.col, g.directive.offset}});
  for (const ProcDecl *p : file->procs) if (p && p->ck_id > 0) out->file_procs.push_back(p->ck_id);
  for (const ProcDecl *p : file->generics) if (p && p->ck_id > 0) out->generic_procs.push_back(p->ck_id);
  for (const CheckDecl *c : file->checks) if (c && c->ck_id > 0) out->check_ids.push_back(c->ck_id);
  for (const StructDecl *d : file->structs) if (d && d->ck_id > 0) out->struct_ids.push_back(d->ck_id);
  for (const UnionDecl *d : file->unions) if (d && d->ck_id > 0) out->union_ids.push_back(d->ck_id);
  for (const ConstDecl *d : file->constants) if (d && d->ck_id > 0) out->const_ids.push_back(d->ck_id);
  out->notrap_flags.assign((size_t)out->nodes.count, 0u);
  if (file->trap_elide) {
    out->has_trap_plan = true;
    const TrapElidePlan &tp = *file->trap_elide;
    for (const Expr *e : tp.no_trap_exprs) if (e && e->ck_id > 0 && e->ck_id < out->nodes.count) out->notrap_flags[(size_t)e->ck_id] |= 1u;
    for (const Stmt *s : tp.no_trap_assigns) if (s && s->ck_id > 0 && s->ck_id < out->nodes.count) out->notrap_flags[(size_t)s->ck_id] |= 1u;
    for (const Stmt *s : tp.proved_asserts) if (s && s->ck_id > 0 && s->ck_id < out->nodes.count) out->notrap_flags[(size_t)s->ck_id] |= 1u;
    for (const Stmt *s : tp.proved_while_decreases) if (s && s->ck_id > 0 && s->ck_id < out->nodes.count) out->notrap_flags[(size_t)s->ck_id] |= 2u;
    for (const Stmt *s : tp.proved_loop_invariants) if (s && s->ck_id > 0 && s->ck_id < out->nodes.count) out->notrap_flags[(size_t)s->ck_id] |= 4u;
  }
  return true;
}

static void mark_check_nodes(const PassInput &pin, std::vector<uint8_t> *is_check) {
  is_check->assign((size_t)pin.nodes.count, 0u);
  for (int64_t cid : pin.check_ids) {
    if (cid > 0 && cid < pin.nodes.count) {
      const int64_t cp = pin.nodes.data[cid].a;
      if (cp > 0 && cp < pin.nodes.count) (*is_check)[(size_t)cp] = 1u;
    }
  }
}

static bool collect_pass_facts(const File *file, const PassInput &pin, bool language, PassFacts *out) {
  std::vector<int64_t> node_to_idx((size_t)pin.nodes.count), expr_stamp((size_t)pin.nodes.count), type_stamp((size_t)pin.types.count);
  std::vector<uint8_t> type_vis((size_t)pin.types.count, 0u);
  size_t proc_cap = pin.file_procs.size() + pin.check_ids.size() + 32;
  size_t edge_cap = std::max<size_t>(256, proc_cap * 8);
  size_t site_cap = std::max<size_t>(512, (size_t)pin.nodes.count / 2 + 64);
  for (int attempt = 0; attempt < 12; attempt++) {
    out->procs.resize(proc_cap);
    out->edges.resize(edge_cap);
    out->edge_locs.resize(edge_cap);
    out->sites.resize(site_cap);
    out->site_locs.resize(site_cap);
    out->counts = EFF_collect(
        pin.types, pin.nodes, {pin.file_procs.data(), (int64_t)pin.file_procs.size()},
        {pin.check_ids.data(), (int64_t)pin.check_ids.size()}, language, file->has_transactions, pin.has_trap_plan,
        {pin.notrap_flags.data(), (int64_t)pin.notrap_flags.size()},
        {node_to_idx.data(), (int64_t)node_to_idx.size()}, {expr_stamp.data(), (int64_t)expr_stamp.size()},
        {type_stamp.data(), (int64_t)type_stamp.size()}, pass_v_bool(type_vis),
        {out->procs.data(), (int64_t)out->procs.size()}, {out->edges.data(), (int64_t)out->edges.size()},
        {out->edge_locs.data(), (int64_t)out->edge_locs.size()}, {out->sites.data(), (int64_t)out->sites.size()},
        {out->site_locs.data(), (int64_t)out->site_locs.size()});
    if (out->counts.ok) {
      out->procs.resize((size_t)out->counts.proc_count);
      out->edges.resize((size_t)out->counts.edge_count);
      out->edge_locs.resize((size_t)out->counts.edge_count);
      out->sites.resize((size_t)out->counts.site_count);
      out->site_locs.resize((size_t)out->counts.site_count);
      return true;
    }
    proc_cap *= 2;
    edge_cap *= 2;
    site_cap *= 2;
  }
  return false;
}

static void emit_cnp_diags(const Source *src, const std::vector<coax_t_CNP_Diag> &diags, int64_t count, const std::vector<uint8_t> &dbuf) {
  for (int64_t i = 0; i < count && (size_t)i < diags.size(); i++) {
    const auto &d = diags[(size_t)i];
    const std::string code(d.code.data, (size_t)d.code.count);
    const std::string msg(reinterpret_cast<const char *>(dbuf.data()) + d.msg_off, (size_t)d.msg_len);
    const std::string fix(reinterpret_cast<const char *>(dbuf.data()) + d.fix_off, (size_t)d.fix_len);
    error_at(src, Loc{(int32_t)d.loc.line, (int32_t)d.loc.column, (int32_t)d.loc.offset}, code.c_str(), msg, fix);
  }
}

static bool run_cnp_admit(const File *file, const PassInput &pin, const EmitOptions &opts, bool emit_diags,
                          std::vector<coax_t_CNP_ProcSummary> *summaries_out,
                          std::vector<coax_t_CNP_Interval> *intervals_out) {
  const bool is_dev_or_bpf = opts.bpf || opts.cuda || opts.metal_compute || opts.quantity_device;
  std::vector<int64_t> node_to_idx((size_t)pin.nodes.count);
  std::vector<uint8_t> type_vis((size_t)pin.types.count, 0u);
  std::vector<coax_t_CNP_ProcSummary> summaries(std::max<size_t>(1, pin.file_procs.size()));
  size_t edge_cap = std::max<size_t>(256, pin.file_procs.size() * 8);
  size_t callee_cap = std::max<size_t>(128, pin.file_procs.size() * 4);
  size_t loc_cap = 256, rw_cap = 256, iv_cap = 256, diag_cap = 64, dbuf_cap = 8192;
  for (int attempt = 0; attempt < 12; attempt++) {
    std::vector<coax_t_EF_Edge> edges(edge_cap);
    std::vector<coax_t_CNP_Callee> callees(callee_cap);
    std::vector<coax_string> locals_buf(loc_cap), rnames(rw_cap);
    std::vector<uint8_t> rkinds(rw_cap, 0u);
    std::vector<coax_t_CNP_Interval> intervals(iv_cap);
    std::vector<coax_t_CNP_Diag> diags(diag_cap);
    std::vector<uint8_t> dbuf(dbuf_cap);
    const auto res = CNP_admit(
        pin.types, pin.nodes, {pin.units.data(), (int64_t)pin.units.size()},
        {pin.first_lines.data(), (int64_t)pin.first_lines.size()},
        {pin.gens.data(), (int64_t)pin.gens.size()},
        {pin.file_procs.data(), (int64_t)pin.file_procs.size()},
        is_dev_or_bpf, opts.wrapping, emit_diags,
        {node_to_idx.data(), (int64_t)node_to_idx.size()},
        {edges.data(), (int64_t)edges.size()}, {callees.data(), (int64_t)callees.size()},
        {summaries.data(), (int64_t)summaries.size()}, {locals_buf.data(), (int64_t)locals_buf.size()},
        pass_v_bool(type_vis), pass_v_bool(rkinds), {rnames.data(), (int64_t)rnames.size()},
        {intervals.data(), (int64_t)intervals.size()},
        {diags.data(), (int64_t)diags.size()}, {dbuf.data(), (int64_t)dbuf.size()});
    if (!res.overflow) {
      if (emit_diags && res.diag_count > 0) emit_cnp_diags(file->src, diags, res.diag_count, dbuf);
      if (summaries_out) {
        summaries.resize(pin.file_procs.size());
        *summaries_out = std::move(summaries);
      }
      if (intervals_out) {
        intervals.resize((size_t)res.interval_count);
        *intervals_out = std::move(intervals);
      }
      return res.ok;
    }
    edge_cap *= 2; callee_cap *= 2; loc_cap *= 2; rw_cap *= 2; iv_cap *= 2; diag_cap *= 2; dbuf_cap *= 2;
  }
  return false;
}

static bool effect_contracts(const File *file, const EmitOptions &opts) {
  if (file->has_transactions && opts.quantity_device) {
    error_at(file->src, {1, 1, 0}, "E0971", "transaction undo scopes are not qualified for device output");
    return false;
  }
  PassInput pin;
  if (!build_pass_input(file, false, &pin)) return false;
  if (!run_cnp_admit(file, pin, opts, true, nullptr, nullptr)) return false;
  std::vector<int64_t> node_to_idx((size_t)pin.nodes.count), expr_stamp((size_t)pin.nodes.count), type_stamp((size_t)pin.types.count);
  std::vector<uint8_t> type_vis((size_t)pin.types.count, 0u), is_check((size_t)pin.nodes.count, 0u);
  size_t proc_cap = pin.file_procs.size() + pin.check_ids.size() + 32;
  size_t edge_cap = std::max<size_t>(256, proc_cap * 8);
  size_t site_cap = std::max<size_t>(512, (size_t)pin.nodes.count / 2 + 64);
  size_t diag_cap = 64, dbuf_cap = 16384;
  for (int attempt = 0; attempt < 12; attempt++) {
    std::vector<coax_t_EFF_ProcEntry> out_procs(proc_cap);
    std::vector<coax_t_EF_Edge> raw_edges(edge_cap);
    std::vector<coax_t_AG_Loc> edge_locs(edge_cap);
    std::vector<coax_t_EF_Site> raw_sites(site_cap);
    std::vector<coax_t_AG_Loc> site_locs(site_cap);
    std::vector<coax_t_EC_Procedure> ec_procs(proc_cap);
    std::vector<coax_t_EC_Edge> ec_edges(edge_cap);
    std::vector<coax_t_EC_Site> ec_sites(site_cap);
    std::vector<uint8_t> script_roots(proc_cap, 0u);
    std::vector<int64_t> parent(proc_cap), via(proc_cap), queue(proc_cap);
    std::vector<coax_t_CNP_Diag> diags(diag_cap);
    std::vector<uint8_t> dbuf(dbuf_cap);
    const auto res = EFF_check_contracts(
        pin.types, pin.nodes, {pin.units.data(), (int64_t)pin.units.size()},
        {pin.gens.data(), (int64_t)pin.gens.size()},
        {pin.file_procs.data(), (int64_t)pin.file_procs.size()},
        {pin.generic_procs.data(), (int64_t)pin.generic_procs.size()},
        {pin.check_ids.data(), (int64_t)pin.check_ids.size()},
        g_require_effect_declarations, file->has_transactions, opts.quantity_device, opts.wrapping,
        pin.has_trap_plan, {pin.notrap_flags.data(), (int64_t)pin.notrap_flags.size()},
        {node_to_idx.data(), (int64_t)node_to_idx.size()}, {expr_stamp.data(), (int64_t)expr_stamp.size()},
        {type_stamp.data(), (int64_t)type_stamp.size()}, pass_v_bool(type_vis), pass_v_bool(is_check),
        {out_procs.data(), (int64_t)out_procs.size()}, {raw_edges.data(), (int64_t)raw_edges.size()},
        {edge_locs.data(), (int64_t)edge_locs.size()}, {raw_sites.data(), (int64_t)raw_sites.size()},
        {site_locs.data(), (int64_t)site_locs.size()}, {ec_procs.data(), (int64_t)ec_procs.size()},
        {ec_edges.data(), (int64_t)ec_edges.size()}, {ec_sites.data(), (int64_t)ec_sites.size()},
        pass_v_bool(script_roots), {parent.data(), (int64_t)parent.size()},
        {via.data(), (int64_t)via.size()}, {queue.data(), (int64_t)queue.size()},
        {diags.data(), (int64_t)diags.size()}, {dbuf.data(), (int64_t)dbuf.size()});
    if (!res.overflow) {
      if (res.diag_count > 0) emit_cnp_diags(file->src, diags, res.diag_count, dbuf);
      return res.ok;
    }
    proc_cap *= 2; edge_cap *= 2; site_cap *= 2; diag_cap *= 2; dbuf_cap *= 2;
  }
  return false;
}

static bool run_script_profile_impl(const File *file, PassInput *pin_out, int64_t *state_tid_out,
                                    std::vector<int64_t> *handlers_out, std::vector<int64_t> *imports_out) {
  if (!file || !file->src || file->src->units.empty()) return true;
  bool any_script = false;
  for (const auto &u : file->src->units) if (u->script == 1) { any_script = true; break; }
  if (!any_script) return true;
  PassInput local_pin;
  PassInput &pin = pin_out ? *pin_out : local_pin;
  if (!build_pass_input(file, false, &pin)) return false;
  const int64_t hc = SP_handlers();
  std::vector<int64_t> node_to_idx((size_t)pin.nodes.count), expr_stamp((size_t)pin.nodes.count), type_stamp((size_t)pin.types.count);
  std::vector<uint8_t> type_vis((size_t)pin.types.count, 0u), is_check((size_t)pin.nodes.count, 0u);
  size_t proc_cap = pin.file_procs.size() + pin.check_ids.size() + 32;
  size_t edge_cap = std::max<size_t>(256, proc_cap * 8);
  size_t site_cap = std::max<size_t>(512, (size_t)pin.nodes.count / 2 + 64);
  size_t diag_cap = 64, dbuf_cap = 8192;
  for (int attempt = 0; attempt < 12; attempt++) {
    std::vector<coax_t_EFF_ProcEntry> out_procs(proc_cap);
    std::vector<coax_t_EF_Edge> raw_edges(edge_cap);
    std::vector<coax_t_AG_Loc> edge_locs(edge_cap), site_locs(site_cap);
    std::vector<coax_t_EF_Site> raw_sites(site_cap);
    std::vector<coax_t_SP_Edge> sp_edges(edge_cap);
    std::vector<uint8_t> sp_seen(proc_cap, 0u);
    std::vector<int64_t> sp_stack(proc_cap), sp_cursor(proc_cap), handlers((size_t)hc, 0), imports(std::max<size_t>(16, pin.file_procs.size()));
    std::vector<coax_t_CNP_Diag> diags(diag_cap);
    std::vector<uint8_t> dbuf(dbuf_cap);
    const auto res = EFF_script_profile(
        pin.types, pin.nodes, {pin.units.data(), (int64_t)pin.units.size()},
        {pin.script_locs.data(), (int64_t)pin.script_locs.size()},
        {pin.gens.data(), (int64_t)pin.gens.size()},
        {pin.file_procs.data(), (int64_t)pin.file_procs.size()},
        {pin.check_ids.data(), (int64_t)pin.check_ids.size()},
        file->has_transactions, {pin.notrap_flags.data(), (int64_t)pin.notrap_flags.size()},
        {node_to_idx.data(), (int64_t)node_to_idx.size()}, {expr_stamp.data(), (int64_t)expr_stamp.size()},
        {type_stamp.data(), (int64_t)type_stamp.size()}, pass_v_bool(type_vis), pass_v_bool(is_check),
        {out_procs.data(), (int64_t)out_procs.size()}, {raw_edges.data(), (int64_t)raw_edges.size()},
        {edge_locs.data(), (int64_t)edge_locs.size()}, {raw_sites.data(), (int64_t)raw_sites.size()},
        {site_locs.data(), (int64_t)site_locs.size()}, {sp_edges.data(), (int64_t)sp_edges.size()},
        {sp_seen.data(), (int64_t)sp_seen.size()}, {sp_stack.data(), (int64_t)sp_stack.size()},
        {sp_cursor.data(), (int64_t)sp_cursor.size()}, {handlers.data(), (int64_t)handlers.size()},
        {imports.data(), (int64_t)imports.size()}, {diags.data(), (int64_t)diags.size()}, {dbuf.data(), (int64_t)dbuf.size()});
    if (!res.overflow) {
      if (res.diag_count > 0) emit_cnp_diags(file->src, diags, res.diag_count, dbuf);
      if (res.ok) {
        if (state_tid_out) *state_tid_out = res.state_type;
        if (handlers_out) *handlers_out = std::move(handlers);
        if (imports_out) {
          imports.resize((size_t)res.import_count);
          *imports_out = std::move(imports);
        }
      }
      return res.ok;
    }
    proc_cap *= 2; edge_cap *= 2; site_cap *= 2; diag_cap *= 2; dbuf_cap *= 2;
  }
  return false;
}

static bool script_profile(const File *file) {
  return run_script_profile_impl(file, nullptr, nullptr, nullptr, nullptr);
}

static bool script_report(const File *file, bool face, std::string *text) {
  if (!file || !file->src || file->src->units.empty() || file->src->units[0]->script != 1) {
    fprintf(stderr, "coax: not a realm script: the entry file declares no #script \"name\";\n");
    return false;
  }
  PassInput pin;
  int64_t state_tid = 0;
  std::vector<int64_t> handlers, imports;
  if (!run_script_profile_impl(file, &pin, &state_tid, &handlers, &imports)) return false;
  std::string st_c, vw_c;
  if (face) {
    for (int64_t hpid : handlers) {
      if (hpid > 0) {
        const auto *hp = static_cast<const ProcDecl *>(file_ag_object(file, hpid));
        if (hp && hp->params.count >= 2 && hp->params[1].type && hp->params[1].type->elem) {
          st_c = host_c_type(file, hp->params[1].type->elem);
          vw_c = host_c_type(file, hp->params[1].type);
          break;
        }
      }
    }
  }
  const std::string &sname = file->src->units[0]->script_name;
  for (size_t cap = 4096; cap <= (1u << 26); cap *= 2) {
    std::vector<uint8_t> out_buf(cap);
    const auto rr = EFR_render_script(
        pin.types, pin.nodes, pass_cstr(sname), state_tid, pass_cstr(st_c), pass_cstr(vw_c),
        {handlers.data(), (int64_t)handlers.size()}, {imports.data(), (int64_t)imports.size()},
        face, {out_buf.data(), (int64_t)out_buf.size()});
    if (rr.status == 0) {
      text->assign(reinterpret_cast<const char *>(out_buf.data()), (size_t)rr.byte_len);
      return true;
    }
    if (rr.status != 1) return false;
  }
  return false;
}

static bool effects_report(const Source *, const File *file, const EmitOptions &opts, const std::string &selected, std::string *text) {
  PassInput pin;
  PassFacts facts;
  if (!build_pass_input(file, true, &pin) || !collect_pass_facts(file, pin, false, &facts)) return false;
  std::vector<coax_t_CNP_ProcSummary> lock_summaries;
  std::vector<coax_t_CNP_Interval> lock_intervals;
  (void)run_cnp_admit(file, pin, opts, false, &lock_summaries, &lock_intervals);
  const size_t n = facts.procs.size();
  std::vector<int64_t> roots_buf(std::max<size_t>(1, n)), parent(std::max<size_t>(1, n)), via(std::max<size_t>(1, n)),
      queue(std::max<size_t>(1, n)), degree(std::max<size_t>(1, n)), witness(9);
  for (size_t cap = 65536; cap <= (1u << 28); cap *= 2) {
    std::vector<uint8_t> out_buf(cap);
    const auto rr = EFR_render_effects(
        pin.nodes, {pin.units.data(), (int64_t)pin.units.size()}, {pin.unit_shas.data(), (int64_t)pin.unit_shas.size()},
        {pin.first_lines.data(), (int64_t)pin.first_lines.size()}, {pin.gens.data(), (int64_t)pin.gens.size()},
        {pin.file_procs.data(), (int64_t)pin.file_procs.size()}, {pin.generic_procs.data(), (int64_t)pin.generic_procs.size()},
        {facts.procs.data(), (int64_t)facts.procs.size()}, {facts.edges.data(), (int64_t)facts.edges.size()},
        {facts.edge_locs.data(), (int64_t)facts.edge_locs.size()}, {facts.sites.data(), (int64_t)facts.sites.size()},
        {facts.site_locs.data(), (int64_t)facts.site_locs.size()},
        {lock_summaries.data(), (int64_t)lock_summaries.size()}, {lock_intervals.data(), (int64_t)lock_intervals.size()},
        opts.wrapping, pass_cstr(selected), {roots_buf.data(), (int64_t)roots_buf.size()},
        {parent.data(), (int64_t)parent.size()}, {via.data(), (int64_t)via.size()},
        {queue.data(), (int64_t)queue.size()}, {degree.data(), (int64_t)degree.size()},
        {witness.data(), (int64_t)witness.size()}, {out_buf.data(), (int64_t)out_buf.size()});
    if (rr.status == 0) {
      text->assign(reinterpret_cast<const char *>(out_buf.data()), (size_t)rr.byte_len);
      return true;
    }
    if (rr.status == 2) {
      fprintf(stderr, "coax: effects procedure '%s' was not found\n", selected.c_str());
      return false;
    }
    if (rr.status != 1) {
      fprintf(stderr, "coax: effects inventory refused graph/capacity status %lld\n", (long long)rr.byte_len);
      return false;
    }
  }
  return false;
}

static bool trust_report(const Source *, const File *file, const EmitOptions &opts, const std::string &selected,
                         const std::string &compiler_sha, std::string *text) {
  PassInput pin;
  PassFacts facts;
  if (!build_pass_input(file, true, &pin) || !collect_pass_facts(file, pin, false, &facts)) return false;
  std::vector<uint8_t> is_check;
  mark_check_nodes(pin, &is_check);
  std::vector<coax_t_CNP_ProcSummary> lock_summaries;
  (void)run_cnp_admit(file, pin, opts, false, &lock_summaries, nullptr);
  const size_t n = std::max<size_t>(1, facts.procs.size());
  const size_t nu = std::max<size_t>(1, pin.units.size());
  std::vector<int64_t> roots_buf(n), parent(n), via(n), queue(n), degree(n), witness(9),
      root_reached(n), fw_off(n), fw_len(n), foreign_nodes(n), unit_order(nu);
  std::vector<uint8_t> reached(n, 0u), root_recursive(n, 0u);
  size_t pool_cap = std::max<size_t>(256, n * 8), str_cap = std::max<size_t>(256, n * 2);
  size_t span_cap = std::max<size_t>(64, n), eq_cap = 256, sig_cap = 4096, out_cap = 65536;
  std::vector<coax_string> unit_pkgs;
  unit_pkgs.reserve(file->src->units.size());
  for (const auto &u : file->src->units) {
    unit_pkgs.push_back(u->packages.empty() ? coax_string{nullptr, 0} : pass_cstr(u->packages[0]));
  }
  std::vector<coax_t_EFR_PkgGrant> pkg_grants;
  std::vector<coax_string> pkg_syms;
  pkg_grants.reserve(file->src->packages.size());
  for (const PackageConfig &pc : file->src->packages) {
    const int64_t off = (int64_t)pkg_syms.size();
    for (const std::string &s : pc.foreign_symbols) pkg_syms.push_back(pass_cstr(s));
    pkg_grants.push_back({pass_cstr(pc.name), pass_cstr(pc.dir), pc.allow_foreign, pc.has_foreign_symbols, off,
                          (int64_t)pc.foreign_symbols.size()});
  }
  const std::string ver(COAX_RELEASE_VERSION);
  for (int attempt = 0; attempt < 12; attempt++) {
    std::vector<int64_t> fw_pool(pool_cap);
    std::vector<coax_string> str_scratch(str_cap), union_strs(str_cap);
    std::vector<uint8_t> sig_scratch(sig_cap), out_buf(out_cap);
    std::vector<coax_t_EFR_Span> spans_buf(span_cap);
    std::vector<coax_t_EFR_EqMutant> eq_buf(eq_cap);
    const auto rr = EFR_render_trust_with_packages(
        pin.types, pin.nodes, {pin.units.data(), (int64_t)pin.units.size()},
        {pin.unit_texts.data(), (int64_t)pin.unit_texts.size()}, {pin.unit_shas.data(), (int64_t)pin.unit_shas.size()},
        {unit_pkgs.data(), (int64_t)unit_pkgs.size()},
        {pkg_grants.data(), (int64_t)pkg_grants.size()}, {pkg_syms.data(), (int64_t)pkg_syms.size()},
        {pin.first_lines.data(), (int64_t)pin.first_lines.size()}, {pin.gens.data(), (int64_t)pin.gens.size()},
        {facts.procs.data(), (int64_t)facts.procs.size()}, pass_rv_bool(is_check),
        {facts.edges.data(), (int64_t)facts.edges.size()}, {facts.sites.data(), (int64_t)facts.sites.size()},
        {lock_summaries.data(), (int64_t)lock_summaries.size()}, opts.library, opts.wrapping,
        pass_cstr(selected), pass_cstr(ver), pass_cstr(compiler_sha),
        {roots_buf.data(), (int64_t)roots_buf.size()}, {parent.data(), (int64_t)parent.size()},
        {via.data(), (int64_t)via.size()}, {queue.data(), (int64_t)queue.size()},
        {degree.data(), (int64_t)degree.size()}, {witness.data(), (int64_t)witness.size()},
        pass_v_bool(reached), {root_reached.data(), (int64_t)root_reached.size()}, pass_v_bool(root_recursive),
        {fw_off.data(), (int64_t)fw_off.size()}, {fw_len.data(), (int64_t)fw_len.size()},
        {fw_pool.data(), (int64_t)fw_pool.size()}, {foreign_nodes.data(), (int64_t)foreign_nodes.size()},
        {unit_order.data(), (int64_t)unit_order.size()}, {str_scratch.data(), (int64_t)str_scratch.size()},
        {union_strs.data(), (int64_t)union_strs.size()}, {sig_scratch.data(), (int64_t)sig_scratch.size()},
        {spans_buf.data(), (int64_t)spans_buf.size()}, {eq_buf.data(), (int64_t)eq_buf.size()},
        {out_buf.data(), (int64_t)out_buf.size()});
    if (rr.status == 0) {
      text->assign(reinterpret_cast<const char *>(out_buf.data()), (size_t)rr.byte_len);
      return true;
    }
    if (rr.status == 2) {
      fprintf(stderr, "coax: trust procedure '%s' was not found\n", selected.c_str());
      return false;
    }
    if (rr.status != 1) {
      fprintf(stderr, "coax: trust manifest refused graph/capacity status %lld\n", (long long)rr.byte_len);
      return false;
    }
    pool_cap *= 2; str_cap *= 2; span_cap *= 2; eq_cap *= 2; sig_cap *= 2; out_cap *= 2;
  }
  return false;
}

bool stack_admit(const File *file, const EmitOptions &opts) {
  if (!opts.quantity_device) return true;
  PassInput pin;
  if (!build_pass_input(file, false, &pin)) return false;
  size_t diag_cap = 32, dbuf_cap = 4096;
  for (int attempt = 0; attempt < 10; attempt++) {
    std::vector<coax_t_CNP_Diag> diags(diag_cap);
    std::vector<uint8_t> dbuf(dbuf_cap);
    const auto res = SSU_stack_admit(
        pin.nodes, {pin.gens.data(), (int64_t)pin.gens.size()},
        {pin.generic_procs.data(), (int64_t)pin.generic_procs.size()},
        {pin.file_procs.data(), (int64_t)pin.file_procs.size()},
        opts.quantity_device, {diags.data(), (int64_t)diags.size()}, {dbuf.data(), (int64_t)dbuf.size()});
    if (!res.overflow) {
      if (res.diag_count > 0) emit_cnp_diags(file->src, diags, res.diag_count, dbuf);
      return res.ok;
    }
    diag_cap *= 2; dbuf_cap *= 2;
  }
  return false;
}

static int run_captured_process(const std::vector<std::string> &args, std::string *out_str, std::string *err_str) {
  if (out_str) out_str->clear();
  if (err_str) err_str->clear();
  int out_pipe[2] = {-1, -1}, err_pipe[2] = {-1, -1};
  if (pipe(out_pipe) != 0) return -1;
  if (pipe(err_pipe) != 0) { close(out_pipe[0]); close(out_pipe[1]); return -1; }
  for (int fd : {out_pipe[0], out_pipe[1], err_pipe[0], err_pipe[1]}) fcntl(fd, F_SETFD, FD_CLOEXEC);
  posix_spawn_file_actions_t actions;
  posix_spawn_file_actions_init(&actions);
  posix_spawn_file_actions_adddup2(&actions, out_pipe[1], STDOUT_FILENO);
  posix_spawn_file_actions_adddup2(&actions, err_pipe[1], STDERR_FILENO);
  for (int fd : {out_pipe[0], out_pipe[1], err_pipe[0], err_pipe[1]}) posix_spawn_file_actions_addclose(&actions, fd);
  std::vector<char *> argv;
  argv.reserve(args.size() + 1);
  for (const std::string &a : args) argv.push_back(const_cast<char *>(a.c_str()));
  argv.push_back(nullptr);
  pid_t pid = -1;
  const int sp_err = posix_spawnp(&pid, argv[0], &actions, nullptr, argv.data(), environ);
  posix_spawn_file_actions_destroy(&actions);
  close(out_pipe[1]);
  close(err_pipe[1]);
  if (sp_err != 0) { close(out_pipe[0]); close(err_pipe[0]); return 127; }
  auto drain_fd = [](int fd, std::string *dst) {
    char buf[4096];
    for (;;) {
      const ssize_t n = read(fd, buf, sizeof buf);
      if (n < 0) { if (errno == EINTR) continue; break; }
      if (n == 0) break;
      if (dst) dst->append(buf, (size_t)n);
    }
    close(fd);
  };
  if (out_str && err_str) {
    std::thread err_reader([&] { drain_fd(err_pipe[0], err_str); });
    drain_fd(out_pipe[0], out_str);
    err_reader.join();
  } else {
    drain_fd(out_pipe[0], out_str);
    drain_fd(err_pipe[0], err_str);
  }
  int status = 0;
  while (waitpid(pid, &status, 0) < 0) if (errno != EINTR) return 1;
  if (WIFEXITED(status)) return WEXITSTATUS(status);
  if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
  return 1;
}

struct CcStackMeta { std::string command, version, target; };

static bool query_cc_stack_meta(CcStackMeta *meta) {
  const char *cc_env = getenv("COAX_CC");
  const std::string cc = (cc_env && *cc_env) ? std::string(cc_env) : std::string("cc");
  const char *path_env = getenv("PATH");
  const std::string cache_key = cc + "\n" + (path_env ? std::string(path_env) : std::string());
  static std::mutex mu;
  static std::string cached_key;
  static CcStackMeta cached_meta;
  {
    std::lock_guard<std::mutex> lock(mu);
    if (!cached_key.empty() && cached_key == cache_key) { *meta = cached_meta; return true; }
  }
  std::string ver_out, ver_err, tgt_out, tgt_err;
  if (run_captured_process({cc, "--version"}, &ver_out, &ver_err) != 0 && ver_out.empty() && ver_err.empty()) {
    fprintf(stderr, "coax: cannot query C compiler '%s --version'\n", cc.c_str());
    return false;
  }
  const std::string &ver_src = !ver_out.empty() ? ver_out : ver_err;
  const coax_string vl = SSU_first_trimmed_line(pass_cstr(ver_src));
  if (run_captured_process({cc, "-dumpmachine"}, &tgt_out, &tgt_err) != 0 && tgt_out.empty()) {
    fprintf(stderr, "coax: cannot query C compiler target triple via '%s -dumpmachine'\n", cc.c_str());
    return false;
  }
  const coax_string tl = SSU_first_trimmed_line(pass_cstr(tgt_out));
  meta->command = cc;
  meta->version.assign(vl.data, (size_t)vl.count);
  meta->target.assign(tl.data, (size_t)tl.count);
  {
    std::lock_guard<std::mutex> lock(mu);
    cached_key = cache_key;
    cached_meta = *meta;
  }
  return true;
}

static bool compile_and_extract_su(const std::string &cc, const EmitOptions &c_opts, const std::string &c_source,
                                   std::string *su_text_out, std::vector<coax_t_SSU_SuRecord> *su_recs_out) {
  const char *tmp = getenv("TMPDIR");
  std::string dir = std::string(tmp && *tmp ? tmp : "/tmp");
  if (dir.back() != '/') dir += '/';
  dir += "coax-stack-XXXXXX";
  if (!mkdtemp(&dir[0])) {
    fprintf(stderr, "coax: cannot create temporary directory for -fstack-usage\n");
    return false;
  }
  struct DirCleanup {
    std::string path;
    ~DirCleanup() { std::error_code ec; std::filesystem::remove_all(path, ec); }
  } cleanup{dir};
  const std::string c_path = dir + "/unit.c", o_path = dir + "/unit.o", su_path = dir + "/unit.su";
  {
    std::ofstream cf(c_path, std::ios::binary);
    cf.write(c_source.data(), (std::streamsize)c_source.size());
    if (!cf.good()) {
      fprintf(stderr, "coax: cannot write temporary C source for -fstack-usage\n");
      return false;
    }
  }
  const std::vector<std::string> args = {
      cc, "-std=c11", "-w", "-O" + std::to_string(c_opts.optimization),
      "-ffp-contract=off", "-fno-builtin-sin", "-fno-builtin-cos",
      "-fstack-usage", "-c", "-o", o_path, c_path};
  std::string cc_out, cc_err;
  const int rc = run_captured_process(args, &cc_out, &cc_err);
  if (rc != 0) {
    fprintf(stderr, "coax: C compiler '%s' failed under -fstack-usage (exit %d)%s%s\n",
            cc.c_str(), rc, cc_err.empty() ? "" : ": ", cc_err.c_str());
    return false;
  }
  std::string found_su = su_path;
  std::error_code ec;
  if (!std::filesystem::is_regular_file(found_su, ec)) {
    found_su.clear();
    for (const auto &entry : std::filesystem::directory_iterator(dir, ec)) {
      if (entry.is_regular_file(ec) && entry.path().extension() == ".su") { found_su = entry.path().string(); break; }
    }
  }
  if (found_su.empty()) {
    fprintf(stderr, "coax: C compiler '%s' produced no .su output under -fstack-usage\n", cc.c_str());
    return false;
  }
  std::ifstream sf(found_su, std::ios::binary);
  if (!sf.good()) { fprintf(stderr, "coax: cannot read '%s'\n", found_su.c_str()); return false; }
  su_text_out->assign(std::istreambuf_iterator<char>(sf), std::istreambuf_iterator<char>());
  size_t rec_cap = std::max<size_t>(128, su_text_out->size() / 16 + 32);
  for (int attempt = 0; attempt < 10; attempt++) {
    su_recs_out->resize(rec_cap);
    std::vector<uint8_t> err_buf(1024);
    const auto pr = SSU_parse_su_text(pass_cstr(*su_text_out), {su_recs_out->data(), (int64_t)su_recs_out->size()},
                                      {err_buf.data(), (int64_t)err_buf.size()});
    if (!pr.overflow) {
      if (!pr.ok) {
        fprintf(stderr, "coax: %.*s\n", (int)pr.err_msg.count, pr.err_msg.data);
        return false;
      }
      su_recs_out->resize((size_t)pr.count);
      return true;
    }
    rec_cap *= 2;
  }
  return false;
}

static bool run_stack_pass(const File *file, const EmitOptions &in_opts, bool match_build_defaults,
                           const std::string &selected, bool enforce_bounds, bool render_json,
                           const std::string &compiler_sha, std::string *text_out) {
  PassInput pin;
  PassFacts facts;
  if (!build_pass_input(file, false, &pin) || !collect_pass_facts(file, pin, false, &facts)) return false;
  std::vector<uint8_t> is_check;
  mark_check_nodes(pin, &is_check);
  const size_t n_ef = std::max<size_t>(1, facts.procs.size());
  std::vector<int64_t> all_procs(n_ef), report_roots(n_ef), bound_roots(n_ef), keep_pids(n_ef);
  coax_t_SSU_PlanResult plan{};
  for (size_t stk_cap = 256; stk_cap <= (1u << 20); stk_cap *= 2) {
    std::vector<coax_t_SSU_Frame> stk(stk_cap);
    plan = SSU_plan_roots(
        pin.nodes, {facts.procs.data(), (int64_t)facts.procs.size()},
        {pin.file_procs.data(), (int64_t)pin.file_procs.size()}, pass_rv_bool(is_check),
        {pin.units.data(), (int64_t)pin.units.size()}, {pin.first_lines.data(), (int64_t)pin.first_lines.size()},
        {pin.gens.data(), (int64_t)pin.gens.size()}, pass_cstr(file->src->path),
        in_opts.library, file->has_parallel_for, enforce_bounds, pass_cstr(selected),
        {stk.data(), (int64_t)stk.size()}, {all_procs.data(), (int64_t)all_procs.size()},
        {report_roots.data(), (int64_t)report_roots.size()}, {bound_roots.data(), (int64_t)bound_roots.size()},
        {keep_pids.data(), (int64_t)keep_pids.size()});
    if (plan.status != 1) break;
  }
  if (plan.status == 2) {
    fprintf(stderr, "coax: stack procedure '%s' was not found\n", selected.c_str());
    return false;
  }
  if (plan.status != 0) return false;
  all_procs.resize((size_t)plan.all_count);
  report_roots.resize((size_t)plan.report_count);
  bound_roots.resize((size_t)plan.bound_count);
  EmitOptions c_opts = in_opts;
  c_opts.library = plan.effective_library;
  if (match_build_defaults && c_opts.development && c_opts.optimization == 0 && !c_opts.bpf) c_opts.debug_info = true;
  std::unordered_set<const ProcDecl *> keep_roots;
  for (int64_t i = 0; i < plan.keep_count; i++) {
    const auto *p = static_cast<const ProcDecl *>(file_ag_object(file, keep_pids[(size_t)i]));
    if (p) keep_roots.insert(p);
  }
  CcStackMeta cc_meta;
  if (!query_cc_stack_meta(&cc_meta)) return false;
  const StackCPlan c_plan = emit_c_for_stack(file, c_opts, keep_roots);
  std::string su_text;
  std::vector<coax_t_SSU_SuRecord> su_recs;
  if (!compile_and_extract_su(cc_meta.command, c_opts, c_plan.c_source, &su_text, &su_recs)) return false;

  std::vector<coax_t_SSU_ProcCInfo> cinfo_procs;
  std::vector<coax_string> cinfo_helpers;
  cinfo_procs.reserve(c_plan.procs.size());
  for (const StackProcCInfo &ci : c_plan.procs) {
    if (!ci.proc || ci.proc->ck_id <= 0) continue;
    const int64_t hoff = (int64_t)cinfo_helpers.size();
    for (const std::string &hsym : ci.helper_calls) cinfo_helpers.push_back(pass_cstr(hsym));
    cinfo_procs.push_back({ci.proc->ck_id, pass_cstr(ci.c_symbol), pass_cstr(ci.wrapper_c_symbol),
                           hoff, (int64_t)ci.helper_calls.size()});
  }
  std::vector<coax_t_SSU_HelperEdge> rt_edges;
  for (const auto &[hsym, callees] : c_plan.runtime_helper_edges) {
    for (const std::string &csym : callees) rt_edges.push_back({pass_cstr(hsym), pass_cstr(csym)});
  }

  size_t gn_cap = all_procs.size() + cinfo_helpers.size() + rt_edges.size() * 2 + 32;
  size_t ed_cap = std::max<size_t>(256, facts.edges.size() + cinfo_helpers.size() + rt_edges.size() + 64);
  size_t sym_cap = std::max<size_t>(4096, all_procs.size() * 64), dfs_cap = 512, cal_cap = 256;
  size_t diag_cap = 64, msg_cap = 16384, out_cap = render_json ? 65536 : 64;
  const std::string ver(COAX_RELEASE_VERSION);
  for (int attempt = 0; attempt < 12; attempt++) {
    std::vector<uint8_t> sym_buf(sym_cap), msg_buf(msg_cap), out_buf(out_cap);
    std::vector<coax_t_SSU_Frame> dfs_stack(dfs_cap);
    std::vector<coax_t_CNP_Callee> callees_buf(cal_cap);
    std::vector<coax_t_SSU_GraphNode> gnodes(gn_cap);
    std::vector<coax_t_SB_Node> sb_nodes(gn_cap);
    std::vector<coax_t_SB_Edge> edges_buf(ed_cap);
    std::vector<int64_t> sb_parent(gn_cap), sb_queue(gn_cap), sb_indeg(gn_cap), sb_bytes(gn_cap),
        sb_next(gn_cap), cyc_par(gn_cap), cyc_q(gn_cap), cyc_tmp(gn_cap), path_buf(gn_cap);
    std::vector<coax_t_SSU_WitnessStep> steps_buf(gn_cap);
    std::vector<coax_t_CNP_Diag> diags(diag_cap);
    const auto rr = SSU_analyze_and_render(
        pin.types, pin.nodes, {pin.units.data(), (int64_t)pin.units.size()},
        {pin.first_lines.data(), (int64_t)pin.first_lines.size()}, {pin.gens.data(), (int64_t)pin.gens.size()},
        pass_cstr(file->src->path), {all_procs.data(), (int64_t)all_procs.size()},
        {report_roots.data(), (int64_t)report_roots.size()}, {bound_roots.data(), (int64_t)bound_roots.size()},
        {facts.procs.data(), (int64_t)facts.procs.size()}, {facts.edges.data(), (int64_t)facts.edges.size()},
        {cinfo_procs.data(), (int64_t)cinfo_procs.size()}, {cinfo_helpers.data(), (int64_t)cinfo_helpers.size()},
        {rt_edges.data(), (int64_t)rt_edges.size()}, c_plan.has_c_main_wrapper, pass_cstr(c_plan.main_body_symbol),
        {su_recs.data(), (int64_t)su_recs.size()}, file->has_parallel_for, enforce_bounds,
        c_opts.wrapping, c_opts.development, c_opts.optimization, render_json,
        pass_cstr(ver), pass_cstr(compiler_sha), pass_cstr(cc_meta.command), pass_cstr(cc_meta.version), pass_cstr(cc_meta.target),
        {sym_buf.data(), (int64_t)sym_buf.size()}, {dfs_stack.data(), (int64_t)dfs_stack.size()},
        {callees_buf.data(), (int64_t)callees_buf.size()}, {gnodes.data(), (int64_t)gnodes.size()},
        {sb_nodes.data(), (int64_t)sb_nodes.size()}, {edges_buf.data(), (int64_t)edges_buf.size()},
        {sb_parent.data(), (int64_t)sb_parent.size()}, {sb_queue.data(), (int64_t)sb_queue.size()},
        {sb_indeg.data(), (int64_t)sb_indeg.size()}, {sb_bytes.data(), (int64_t)sb_bytes.size()},
        {sb_next.data(), (int64_t)sb_next.size()}, {cyc_par.data(), (int64_t)cyc_par.size()},
        {cyc_q.data(), (int64_t)cyc_q.size()}, {cyc_tmp.data(), (int64_t)cyc_tmp.size()},
        {path_buf.data(), (int64_t)path_buf.size()}, {steps_buf.data(), (int64_t)steps_buf.size()},
        {diags.data(), (int64_t)diags.size()}, {msg_buf.data(), (int64_t)msg_buf.size()}, {out_buf.data(), (int64_t)out_buf.size()});
    if (rr.status != 1) {
      if (rr.diag_count > 0) emit_cnp_diags(file->src, diags, rr.diag_count, msg_buf);
      if (rr.status == 0 && render_json && text_out)
        text_out->assign(reinterpret_cast<const char *>(out_buf.data()), (size_t)rr.json_len);
      return rr.status == 0;
    }
    gn_cap *= 2; ed_cap *= 2; sym_cap *= 2; dfs_cap *= 2; cal_cap *= 2; diag_cap *= 2; msg_cap *= 2;
    if (render_json) out_cap *= 2;
  }
  return false;
}

static bool stack_bound_verify(const Source *, const File *file, const EmitOptions &opts) {
  if (!file->has_stack_bounds) return true;
  bool any_coax_bound = file->has_parallel_for;
  for (const ProcDecl *p : file->procs) {
    if (!p->foreign && !p->check_unit && p->has_stack_bound) { any_coax_bound = true; break; }
  }
  if (!any_coax_bound) return true;
  const bool ok = run_stack_pass(file, opts, false, "", true, false, "", nullptr);
  if (!ok && g_error_count > 0 && !g_json_errors)
    fprintf(stderr, "%d error%s\n", g_error_count, g_error_count == 1 ? "" : "s");
  return ok;
}

static bool stack_report(const Source *, const File *file, const EmitOptions &opts,
                         const std::string &selected, const std::string &compiler_sha, std::string *text) {
  const bool ok = run_stack_pass(file, opts, true, selected, true, true, compiler_sha, text);
  if (!ok && g_error_count > 0 && !g_json_errors)
    fprintf(stderr, "%d error%s\n", g_error_count, g_error_count == 1 ? "" : "s");
  return ok;
}

static uint32_t host_sandbox_arch() {
#if defined(__linux__) && defined(__x86_64__)
  return 1u;
#elif defined(__linux__) && defined(__aarch64__)
  return 2u;
#elif defined(__APPLE__) && defined(__aarch64__)
  return 3u;
#else
  return 0u;
#endif
}

bool sandbox_admit(const File *file, const EmitOptions &opts) {
  PassInput pin;
  if (!build_pass_input(file, false, &pin)) return false;
  const bool strict_conf = opts.lock_syscalls || !opts.emit_sandbox_dir.empty() || file->has_sandbox_strict;
  bool has_cap_mod = false;
  for (const auto &u : file->src->units) {
    if (u->module == "coax.sys.capabilities") { has_cap_mod = true; break; }
  }
  PassFacts facts;
  if ((strict_conf || has_cap_mod || opts.sandbox_target.empty()) && (strict_conf || has_cap_mod)) {
    if (!collect_pass_facts(file, pin, false, &facts)) return false;
  }
  std::vector<uint8_t> is_check, type_vis((size_t)pin.types.count, 0u);
  mark_check_nodes(pin, &is_check);
  const size_t n = std::max<size_t>(1, facts.procs.size());
  std::vector<int64_t> roots_buf(n), parent(n), via(n), queue(n), degree(n), witness(9),
      root_reached(n), fw_off(n), fw_len(n), foreign_nodes(n);
  std::vector<uint8_t> reached(n, 0u), root_recursive(n, 0u);
  size_t pool_cap = std::max<size_t>(256, n * 8), diag_cap = 64, msg_cap = 16384;
  for (int attempt = 0; attempt < 10; attempt++) {
    std::vector<int64_t> fw_pool(pool_cap);
    std::vector<coax_t_CNP_Diag> diags(diag_cap);
    std::vector<uint8_t> msg_buf(msg_cap);
    auto edges_copy = facts.edges;
    auto sites_copy = facts.sites;
    const auto res = SBE_sandbox_admit(
        pin.types, pin.nodes, {pin.units.data(), (int64_t)pin.units.size()},
        {pin.first_lines.data(), (int64_t)pin.first_lines.size()}, {pin.gens.data(), (int64_t)pin.gens.size()},
        {pin.sbe_unit_flags.data(), (int64_t)pin.sbe_unit_flags.size()},
        {pin.generic_procs.data(), (int64_t)pin.generic_procs.size()},
        {pin.file_procs.data(), (int64_t)pin.file_procs.size()}, pass_rv_bool(is_check),
        {facts.procs.data(), (int64_t)facts.procs.size()},
        {edges_copy.data(), (int64_t)edges_copy.size()}, {facts.edge_locs.data(), (int64_t)facts.edge_locs.size()},
        {sites_copy.data(), (int64_t)sites_copy.size()}, opts.library, opts.wrapping,
        opts.quantity_device, opts.bpf, opts.freestanding, opts.lock_syscalls, !opts.emit_sandbox_dir.empty(),
        file->has_boundary, file->has_sandbox_strict, pass_cstr(opts.sandbox_target), host_sandbox_arch(),
        {roots_buf.data(), (int64_t)roots_buf.size()}, {parent.data(), (int64_t)parent.size()},
        {via.data(), (int64_t)via.size()}, {queue.data(), (int64_t)queue.size()},
        {degree.data(), (int64_t)degree.size()}, {witness.data(), (int64_t)witness.size()},
        pass_v_bool(reached), {root_reached.data(), (int64_t)root_reached.size()}, pass_v_bool(root_recursive),
        {fw_off.data(), (int64_t)fw_off.size()}, {fw_len.data(), (int64_t)fw_len.size()},
        {fw_pool.data(), (int64_t)fw_pool.size()}, {foreign_nodes.data(), (int64_t)foreign_nodes.size()},
        pass_v_bool(type_vis), {diags.data(), (int64_t)diags.size()}, {msg_buf.data(), (int64_t)msg_buf.size()});
    if (!res.overflow) {
      if (res.diag_count > 0) emit_cnp_diags(file->src, diags, res.diag_count, msg_buf);
      return res.ok;
    }
    pool_cap *= 2; diag_cap *= 2; msg_cap *= 2;
  }
  return false;
}

static bool synthesize_sandbox_bundle(const Source *src, const File *file, const EmitOptions &opts,
                                      const std::string &stem, const std::string &compiler_sha,
                                      std::string *json_out, std::string *header_out, std::string *sb_out) {
  std::string trust_json;
  if (!trust_report(src, file, opts, "", compiler_sha, &trust_json)) return false;
  PassInput pin;
  PassFacts facts;
  if (!build_pass_input(file, false, &pin) || !collect_pass_facts(file, pin, false, &facts)) return false;
  std::vector<uint8_t> is_check;
  mark_check_nodes(pin, &is_check);
  const size_t n = std::max<size_t>(1, facts.procs.size());
  std::vector<int64_t> roots_buf(n), parent(n), via(n), queue(n), degree(n), witness(9),
      root_reached(n), fw_off(n), fw_len(n), foreign_nodes(n);
  std::vector<uint8_t> reached(n, 0u), root_recursive(n, 0u);
  std::vector<coax_t_SBE_SymInsn> sym_scr(256);
  std::vector<coax_t_SBE_BpfInsn> bpf_scr(256);
  size_t pool_cap = std::max<size_t>(256, n * 8), str_cap = 256, j_cap = 32768, h_cap = 131072, sb_cap = 8192;
  const std::string ver(COAX_RELEASE_VERSION);
  for (int attempt = 0; attempt < 10; attempt++) {
    std::vector<int64_t> fw_pool(pool_cap);
    std::vector<coax_string> union_strs(str_cap), ro_strs(str_cap);
    std::vector<uint8_t> json_buf(j_cap), header_buf(h_cap), sb_buf(sb_cap);
    auto edges_copy = facts.edges;
    auto sites_copy = facts.sites;
    const auto ar = SBE_synthesize_artifacts(
        pin.nodes, {pin.units.data(), (int64_t)pin.units.size()},
        {pin.first_lines.data(), (int64_t)pin.first_lines.size()}, {pin.gens.data(), (int64_t)pin.gens.size()},
        pass_rv_bool(is_check), {facts.procs.data(), (int64_t)facts.procs.size()},
        {edges_copy.data(), (int64_t)edges_copy.size()}, {sites_copy.data(), (int64_t)sites_copy.size()},
        opts.library, opts.wrapping, pass_cstr(stem), pass_cstr(ver), pass_cstr(compiler_sha), pass_cstr(trust_json),
        {roots_buf.data(), (int64_t)roots_buf.size()}, {parent.data(), (int64_t)parent.size()},
        {via.data(), (int64_t)via.size()}, {queue.data(), (int64_t)queue.size()},
        {degree.data(), (int64_t)degree.size()}, {witness.data(), (int64_t)witness.size()},
        pass_v_bool(reached), {root_reached.data(), (int64_t)root_reached.size()}, pass_v_bool(root_recursive),
        {fw_off.data(), (int64_t)fw_off.size()}, {fw_len.data(), (int64_t)fw_len.size()},
        {fw_pool.data(), (int64_t)fw_pool.size()}, {foreign_nodes.data(), (int64_t)foreign_nodes.size()},
        {union_strs.data(), (int64_t)union_strs.size()}, {ro_strs.data(), (int64_t)ro_strs.size()},
        {sym_scr.data(), (int64_t)sym_scr.size()}, {bpf_scr.data(), (int64_t)bpf_scr.size()},
        {json_buf.data(), (int64_t)json_buf.size()}, {header_buf.data(), (int64_t)header_buf.size()},
        {sb_buf.data(), (int64_t)sb_buf.size()});
    if (ar.status == 0) {
      if (json_out) json_out->assign(reinterpret_cast<const char *>(json_buf.data()), (size_t)ar.json_len);
      if (header_out) header_out->assign(reinterpret_cast<const char *>(header_buf.data()), (size_t)ar.header_len);
      if (sb_out) sb_out->assign(reinterpret_cast<const char *>(sb_buf.data()), (size_t)ar.seatbelt_len);
      return true;
    }
    if (ar.status != 1) return false;
    pool_cap *= 2; str_cap *= 2; j_cap *= 2; h_cap *= 2; sb_cap *= 2;
  }
  return false;
}

std::string emit_c_sandbox_header(const File *file, const EmitOptions &opts,
                                  const std::string &stem, const std::string &compiler_sha) {
  std::string hdr;
  if (!synthesize_sandbox_bundle(file->src, file, opts, stem, compiler_sha, nullptr, &hdr, nullptr)) return {};
  return hdr;
}

bool emit_sandbox_files(const Source *src, const File *file, const EmitOptions &opts,
                        const std::string &stem, const std::string &compiler_sha) {
  if (opts.emit_sandbox_dir.empty()) return true;
  std::string js, hdr, sb;
  if (!synthesize_sandbox_bundle(src, file, opts, stem, compiler_sha, &js, &hdr, &sb)) return false;
  std::error_code ec;
  std::filesystem::create_directories(opts.emit_sandbox_dir, ec);
  if (ec) {
    fprintf(stderr, "coax: cannot create sandbox output directory '%s': %s\n",
            opts.emit_sandbox_dir.c_str(), ec.message().c_str());
    return false;
  }
  const std::filesystem::path dir(opts.emit_sandbox_dir);
  auto write_atomic = [](const std::filesystem::path &dst, const std::string &bytes) -> bool {
    std::ofstream f(dst, std::ios::binary | std::ios::trunc);
    if (!f) { fprintf(stderr, "coax: cannot write '%s'\n", dst.string().c_str()); return false; }
    f.write(bytes.data(), (std::streamsize)bytes.size());
    f.close();
    if (!f) { fprintf(stderr, "coax: error writing '%s'\n", dst.string().c_str()); return false; }
    return true;
  };
  return write_atomic(dir / (stem + ".sandbox.json"), js) &&
         write_atomic(dir / (stem + ".seccomp.h"), hdr) &&
         write_atomic(dir / (stem + ".sb"), sb);
}

static std::vector<int64_t> collect_emitted_proc_ids(const File *file, const EmitOptions &opts) {
  std::vector<int64_t> pids;
  EcdBridgeInput in;
  if (!build_ecd_input(file, opts, false, false, &in)) return pids;
  for (size_t scale = 1; scale <= 64; scale *= 2) {
    EcdWorkStorage ws; ws.init(file, in, scale);
    ECD_compute_emitted(in.env, ws.view, in.env.opts, ws.view.bool_c);
    if (!ws.st.overflow) {
      for (const ProcDecl *p : file->procs)
        if (p && p->ck_id > 0 && (size_t)p->ck_id < ws.bool_c.size() && ws.bool_c[(size_t)p->ck_id])
          pids.push_back(p->ck_id);
      return pids;
    }
  }
  return pids;
}

static bool eff_freestanding_admit(const File *file, const EmitOptions &opts) {
  PassInput pin;
  if (!build_pass_input(file, false, &pin)) return false;
  const std::vector<int64_t> active = collect_emitted_proc_ids(file, opts);
  std::vector<uint8_t> type_vis((size_t)pin.types.count, 0u);
  size_t diag_cap = 64, dbuf_cap = 8192;
  for (int attempt = 0; attempt < 10; attempt++) {
    std::vector<coax_t_CNP_Diag> diags(diag_cap);
    std::vector<uint8_t> dbuf(dbuf_cap);
    const auto res = EFF_freestanding_admit(
        pin.types, pin.nodes, {pin.units.data(), (int64_t)pin.units.size()},
        {pin.gens.data(), (int64_t)pin.gens.size()},
        {pin.struct_ids.data(), (int64_t)pin.struct_ids.size()},
        {pin.union_ids.data(), (int64_t)pin.union_ids.size()},
        {pin.const_ids.data(), (int64_t)pin.const_ids.size()},
        {active.data(), (int64_t)active.size()}, opts.no_float, pass_v_bool(type_vis),
        {diags.data(), (int64_t)diags.size()}, {dbuf.data(), (int64_t)dbuf.size()});
    if (!res.overflow) {
      if (res.diag_count > 0) emit_cnp_diags(file->src, diags, res.diag_count, dbuf);
      return res.ok;
    }
    diag_cap *= 2; dbuf_cap *= 2;
  }
  return false;
}

static bool eff_bpf_admit(const File *file, const EmitOptions &opts) {
  PassInput pin;
  if (!build_pass_input(file, false, &pin)) return false;
  const std::vector<int64_t> active = collect_emitted_proc_ids(file, opts);
  const size_t np = std::max<size_t>(1, active.size());
  std::vector<int64_t> node_to_idx((size_t)pin.nodes.count), own_stack(np), total_stack(np);
  std::vector<uint8_t> type_vis((size_t)pin.types.count, 0u), color(np);
  size_t edge_cap = std::max<size_t>(256, np * 8), diag_cap = 64, dbuf_cap = 8192;
  for (int attempt = 0; attempt < 10; attempt++) {
    std::vector<coax_t_EF_Edge> edges(edge_cap);
    std::vector<coax_t_AG_Loc> edge_locs(edge_cap);
    std::vector<coax_t_CNP_Diag> diags(diag_cap);
    std::vector<uint8_t> dbuf(dbuf_cap);
    const auto res = EFF_bpf_admit(
        pin.types, pin.nodes, {pin.units.data(), (int64_t)pin.units.size()},
        {pin.gens.data(), (int64_t)pin.gens.size()},
        {pin.struct_ids.data(), (int64_t)pin.struct_ids.size()},
        {pin.union_ids.data(), (int64_t)pin.union_ids.size()},
        {pin.const_ids.data(), (int64_t)pin.const_ids.size()},
        {active.data(), (int64_t)active.size()}, {node_to_idx.data(), (int64_t)node_to_idx.size()},
        pass_v_bool(type_vis), {edges.data(), (int64_t)edges.size()}, {edge_locs.data(), (int64_t)edge_locs.size()},
        {own_stack.data(), (int64_t)own_stack.size()}, {total_stack.data(), (int64_t)total_stack.size()},
        {color.data(), (int64_t)color.size()}, {diags.data(), (int64_t)diags.size()}, {dbuf.data(), (int64_t)dbuf.size()});
    if (!res.overflow) {
      if (res.diag_count > 0) emit_cnp_diags(file->src, diags, res.diag_count, dbuf);
      return res.ok;
    }
    edge_cap *= 2; diag_cap *= 2; dbuf_cap *= 2;
  }
  return false;
}
#endif
} // namespace coax
namespace coax {

bool trap_elide_disabled() {
  const char *v = std::getenv("COAX_NO_TRAP_ELIDE");
  return v && v[0] != '\0' && !(v[0] == '0' && v[1] == '\0');
}

static void sync_ag_trap_node_flags(const File *file, const std::vector<uint8_t> &node_flags, TrapElidePlan *plan) {
  if (!file || !plan) return;
  for (size_t id = 1; id < node_flags.size(); ++id) {
    const uint8_t fl = node_flags[id];
    if (!fl) continue;
    void *obj = file_ag_object(file, (int64_t)id);
    if (!obj) continue;
    if (fl & 1u) plan->no_trap_exprs.insert(static_cast<const Expr *>(obj));
    if (fl & 2u) plan->elided_exprs.insert(static_cast<const Expr *>(obj));
    if (fl & 4u) plan->no_trap_assigns.insert(static_cast<const Stmt *>(obj));
    if (fl & 8u) plan->elided_assigns.insert(static_cast<const Stmt *>(obj));
    if (fl & 16u) plan->proved_asserts.insert(static_cast<const Stmt *>(obj));
    if (fl & 32u) plan->proved_while_decreases.insert(static_cast<const Stmt *>(obj));
    if (fl & 64u) plan->proved_loop_invariants.insert(static_cast<const Stmt *>(obj));
    if (fl & 128u) plan->proved_call_decreases.insert(static_cast<const Expr *>(obj));
  }
}

static bool run_coax_trap_elide(File *file, const EmitOptions &opts, bool enforce_contracts) {
  if (!file) return true;
  auto plan = std::make_shared<TrapElidePlan>();
  plan->codegen_disabled = trap_elide_disabled();
  const int64_t n_nodes = file_ag_node_count(file);
  if (n_nodes <= 0) {
    file->trap_elide = std::move(plan);
    return true;
  }
  std::vector<int64_t> proc_ids(file->procs.count, 0);
  for (int32_t i = 0; i < file->procs.count; ++i)
    proc_ids[(size_t)i] = file->procs[i] ? file->procs[i]->ck_id : 0;
  std::vector<int64_t> generic_ids(file->generics.count, 0);
  for (int32_t i = 0; i < file->generics.count; ++i)
    generic_ids[(size_t)i] = file->generics[i] ? file->generics[i]->ck_id : 0;

  coax_t_TEP_Opts copts{};
  copts.wrapping = opts.wrapping;
  copts.metal = opts.metal;
  copts.cuda = opts.cuda;
  copts.metal_compute = opts.metal_compute;
  copts.quantity_device = opts.quantity_device;
  copts.goals = opts.goals;
  copts.has_verification_contracts = file->has_verification_contracts;
  copts.enforce_contracts = enforce_contracts;

  std::vector<coax_t_TEP_RelDomain> dom_pool(512);
  std::vector<coax_t_TEP_SymInfo> syms_buf(256);
  std::vector<int64_t> tarjan_work(4 * std::max<size_t>(1, proc_ids.size()) + 8, 0);
  std::vector<int64_t> failed_origins(std::max<size_t>(1, proc_ids.size()) + 8, 0);
  std::vector<int64_t> scc_rep((size_t)n_nodes, 0);
  std::vector<uint8_t> node_flags((size_t)n_nodes, 0);
  std::vector<int64_t> elided_counts(std::max<size_t>(1, proc_ids.size()), 0);
  const size_t ret_cap = std::max<size_t>(1024, (size_t)n_nodes / 2 + 64);
  const size_t diag_cap = std::max<size_t>(256, proc_ids.size() * 4 + generic_ids.size() * 4 + 64);
  std::vector<coax_t_TEP_RetainedSite> retained(ret_cap);
  std::vector<coax_t_AG_Diag> diags(diag_cap);
  std::vector<uint8_t> text_buf(std::max<size_t>(262144, ret_cap * 96));

  const coax_t_TEP_RunResult res = TEP_admit_file(
      file_ag_nodes(file), file_ag_types(file),
      {proc_ids.data(), (int64_t)proc_ids.size()},
      {generic_ids.data(), (int64_t)generic_ids.size()},
      copts,
      {dom_pool.data(), (int64_t)dom_pool.size()},
      {syms_buf.data(), (int64_t)syms_buf.size()},
      {tarjan_work.data(), (int64_t)tarjan_work.size()},
      {failed_origins.data(), (int64_t)failed_origins.size()},
      {scc_rep.data(), (int64_t)scc_rep.size()},
      {node_flags.data(), (int64_t)node_flags.size()},
      {elided_counts.data(), (int64_t)elided_counts.size()},
      {retained.data(), (int64_t)retained.size()},
      {diags.data(), (int64_t)diags.size()},
      {text_buf.data(), (int64_t)text_buf.size()});

  for (int32_t i = 0; i < file->procs.count; ++i) {
    const ProcDecl *p = file->procs[i];
    if (!p) continue;
    if (p->ck_id > 0 && (size_t)p->ck_id < scc_rep.size() && scc_rep[(size_t)p->ck_id] > 0) {
      plan->recursive_procs.insert(p);
      if (const auto *rep = static_cast<const ProcDecl *>(file_ag_object(file, scc_rep[(size_t)p->ck_id])))
        plan->scc_rep[p] = rep;
    }
    if (elided_counts[(size_t)i] > 0)
      plan->summaries[p].elided_count = (int32_t)elided_counts[(size_t)i];
  }
  sync_ag_trap_node_flags(file, node_flags, plan.get());

  const int64_t rc = std::min<int64_t>(res.retained_count, (int64_t)retained.size());
  for (int64_t i = 0; i < rc; ++i) {
    const auto &rs = retained[(size_t)i];
    const auto *p = static_cast<const ProcDecl *>(file_ag_object(file, rs.proc_id));
    if (!p) continue;
    plan->summaries[p].retained.push_back({
        Loc{(int32_t)rs.loc.line, (int32_t)rs.loc.column, (int32_t)rs.loc.offset},
        std::string(rs.kind.data ? rs.kind.data : "", (size_t)rs.kind.count),
        std::string(rs.condition.data ? rs.condition.data : "", (size_t)rs.condition.count),
        (bool)rs.in_hot_context});
  }
  if (enforce_contracts) {
    const int64_t dc = std::min<int64_t>(res.diag_count, (int64_t)diags.size());
    for (int64_t i = 0; i < dc; ++i) {
      const auto &d = diags[(size_t)i];
      const std::string code(d.code.data ? d.code.data : "", (size_t)d.code.count);
      const std::string msg(d.message.data ? d.message.data : "", (size_t)d.message.count);
      const std::string fix(d.fix.data ? d.fix.data : "", (size_t)d.fix.count);
      error_at(file->src, Loc{(int32_t)d.loc.line, (int32_t)d.loc.column, (int32_t)d.loc.offset},
               code.c_str(), msg, fix);
    }
  }
  file->trap_elide = std::move(plan);
  return (bool)res.ok;
}

bool trap_elide_admit(File *file, const EmitOptions &opts) {
  return run_coax_trap_elide(file, opts, true);
}

void trap_elide_refresh(File *file, const EmitOptions &opts) {
  (void)run_coax_trap_elide(file, opts, false);
}

}  // namespace coax
namespace coax {
#ifndef COAX_BOOTSTRAP_IMPORTER
static void ag_report_diag(const Source *src, coax_t_AG_Diag d) {
  std::string code(d.code.data, (size_t)d.code.count);
  error_at(src, {(int32_t)d.loc.line, (int32_t)d.loc.column, (int32_t)d.loc.offset}, code.c_str(),
           std::string(d.message.data, (size_t)d.message.count), std::string(d.fix.data, (size_t)d.fix.count));
}
static coax_string ag_str(const std::string &s) { return {s.data(), (int64_t)s.size()}; }

struct ShaderEncodeBufs {
  std::vector<int64_t> procs, reach_p, res_names, all_lnames;
  std::vector<coax_t_SHT_TypeSlot> tslots;
  std::vector<uint32_t> twords, all_bodies, body_buf, ltypes, tree;
  std::vector<coax_t_SHT_Entry> entries;
  std::vector<coax_t_SHT_ProcNames> pnames;
  std::vector<coax_t_SHT_Scope> scope;
  coax_t_SHT_State st{};
  coax_t_SHT_Work wk{};
  int64_t tn = -1;

  bool encode(const File *file, uint32_t mode, const std::string &v, const std::string &f, const std::string &c) {
    for (const ProcDecl *p : file->procs) procs.push_back(p->ck_id);
    tslots.resize(16384); twords.resize(131072); reach_p.resize(std::max<size_t>(procs.size() + 16, 1024));
    entries.resize(1024); res_names.resize(4096); pnames.resize(reach_p.size());
    all_lnames.resize(131072); all_bodies.resize(1u << 20); body_buf.resize(1u << 19);
    ltypes.resize(65536); scope.resize(65536); tree.resize(1u << 20);
    wk = {
      {tslots.data(), (int64_t)tslots.size()}, {twords.data(), (int64_t)twords.size()},
      {reach_p.data(), (int64_t)reach_p.size()}, {entries.data(), (int64_t)entries.size()},
      {res_names.data(), (int64_t)res_names.size()}, {pnames.data(), (int64_t)pnames.size()},
      {all_lnames.data(), (int64_t)all_lnames.size()}, {all_bodies.data(), (int64_t)all_bodies.size()},
      {body_buf.data(), (int64_t)body_buf.size()}, {ltypes.data(), (int64_t)ltypes.size()},
      {scope.data(), (int64_t)scope.size()},
    };
    tn = SHT_encode(file_ag_nodes(file), file_ag_types(file), {procs.data(), (int64_t)procs.size()},
                    mode, ag_str(v), ag_str(f), ag_str(c), {tree.data(), (int64_t)tree.size()}, wk, {&st, 1});
    if (tn < 0) {
      uint8_t mbuf[512];
      ag_report_diag(file->src, SHT_format_diag(st, {mbuf, sizeof mbuf}));
      return false;
    }
    return true;
  }
};
#endif

bool compute_admit(const File *file, bool metal) {
#ifdef COAX_BOOTSTRAP_IMPORTER
  (void)file; (void)metal;
  fprintf(stderr, "coax: coax cuda and coax metal-compute require the final compiler, not build-only stage0\n");
  return false;
#else
  g_warp = WarpInfo{};
  auto nodes = file_ag_nodes(file);
  auto types = file_ag_types(file);
  std::vector<int64_t> procs;
  procs.reserve((size_t)file->procs.count);
  for (const ProcDecl *p : file->procs) procs.push_back(p->ck_id);
  const size_t nc = std::max<size_t>((size_t)nodes.count, 64), tc = std::max<size_t>((size_t)types.count, 32);
  const size_t pc = std::max<size_t>(procs.size() + 16, 64);
  std::vector<coax_t_CMA_Fact> facts(std::max<size_t>(nc * 4, 1024));
  std::vector<coax_t_CMA_DiagItem> diags(std::max<size_t>(nc * 4, 1024));
  std::vector<int64_t> done_p(pc), active_p(pc), seen_p(pc), parts(4096);
  std::unique_ptr<bool[]> seen_t(new bool[tc]());
  std::vector<coax_t_CMA_ArrayUse> arrays(std::max<size_t>(nc / 2, 256));
  std::vector<coax_t_CMA_Range> ranges(std::max<size_t>(nc / 2, 256)), saved_ranges(std::max<size_t>(nc / 2, 256));
  std::vector<coax_t_CMA_GroupIdx> group_idx(nc);
  std::vector<coax_string> str_pool(std::max<size_t>(nc * 4, 65536));
  coax_t_CMA_Work wk{
    {done_p.data(), (int64_t)done_p.size()}, {active_p.data(), (int64_t)active_p.size()},
    {seen_p.data(), (int64_t)seen_p.size()}, {seen_t.get(), (int64_t)tc},
    {arrays.data(), (int64_t)arrays.size()}, {ranges.data(), (int64_t)ranges.size()},
    {saved_ranges.data(), (int64_t)saved_ranges.size()}, {group_idx.data(), (int64_t)group_idx.size()},
    {parts.data(), (int64_t)parts.size()}, {str_pool.data(), (int64_t)str_pool.size()},
  };
  coax_t_CMA_State st{};
  bool ok = CMA_admit(nodes, types, {procs.data(), (int64_t)procs.size()}, metal,
                      {facts.data(), (int64_t)facts.size()}, {diags.data(), (int64_t)diags.size()}, wk, {&st, 1});
  for (int64_t i = 0; i < st.fact_n; i++) {
    const auto &f = facts[(size_t)i];
    void *obj = file_ag_object(file, f.id);
    switch (f.kind) {
      case 1: g_warp.lane_loops.insert((const Stmt *)obj); break;
      case 2: g_warp.lane_arrays.insert((const Stmt *)obj); break;
      case 3: g_warp.lane_index[(const Expr *)obj] = f.aux; break;
      case 4: g_warp.warp_kernels.insert((const ProcDecl *)obj); break;
      case 5: g_warp.mma_calls.insert((const Expr *)obj); break;
      case 6: g_warp.thread_loops[(const Stmt *)obj] = f.aux; break;
      case 7: g_warp.thread_arrays[(const Stmt *)obj] = f.aux; break;
      case 8: g_warp.thread_index[(const Expr *)obj] = f.aux; break;
      case 9: g_warp.group_kernels[(const ProcDecl *)obj] = f.aux; break;
      case 10: {
        auto *d = (const Stmt *)file_ag_object(file, f.aux);
        g_warp.shared_arrays[(const ProcDecl *)obj].push_back(d);
        g_warp.shared_decls.insert(d);
        break;
      }
      case 11: g_warp.accumulators.insert((const Stmt *)obj); break;
      case 12: g_warp.apple_calls[(const Expr *)obj] = (int)f.aux; break;
    }
  }
  uint8_t mbuf[512];
  for (int64_t i = 0; i < st.diag_n; i++)
    ag_report_diag(file->src, CMA_format_diag(diags[(size_t)i], metal, {mbuf, sizeof mbuf}));
  return ok;
#endif
}

bool emit_spirv(const File *file, const std::string &kernel, const std::string &fill, const std::string &stroke, std::string *out) {
#ifdef COAX_BOOTSTRAP_IMPORTER
  (void)file; (void)kernel; (void)fill; (void)stroke; (void)out;
  fprintf(stderr, "coax: coax spirv requires the final compiler, not build-only stage0\n");
  return false;
#else
  std::vector<int64_t> procs, structs;
  for (const ProcDecl *p : file->procs) procs.push_back(p->ck_id);
  for (const StructDecl *d : file->structs) structs.push_back(d->ck_id);
  std::vector<uint32_t> tree(1u << 20), body(1u << 20), ltypes(65536);
  std::vector<coax_t_SVT_Scope> scope(65536);
  coax_t_SVT_State st{};
  int64_t tn = SVT_encode(file_ag_nodes(file), {procs.data(), (int64_t)procs.size()}, {structs.data(), (int64_t)structs.size()},
                          ag_str(kernel), ag_str(fill), ag_str(stroke),
                          {tree.data(), (int64_t)tree.size()}, {body.data(), (int64_t)body.size()},
                          {ltypes.data(), (int64_t)ltypes.size()}, {scope.data(), (int64_t)scope.size()}, {&st, 1});
  if (tn < 0) {
    uint8_t mbuf[512], fbuf[256];
    ag_report_diag(file->src, SVT_format_diag(st, {mbuf, sizeof mbuf}, {fbuf, sizeof fbuf}));
    return false;
  }
  std::vector<uint32_t> words(1u << 20), work(1u << 20);
  int64_t n = SV_lower({tree.data(), tn}, {words.data(), (int64_t)words.size()}, {work.data(), (int64_t)work.size()});
  if (n <= 0) {
    coax_string text = SV_reason_text((uint32_t)-n);
    error_at(file->src, {1, 1, 0}, "E0704", std::string(text.data, (size_t)text.count) + " is outside the SPIR-V lowering",
             "coax spirv lowers what coax metal accepts: f32 and bool, if/else and calls");
    return false;
  }
  out->assign((const char *)words.data(), (size_t)n * 4);
  return true;
#endif
}

bool emit_shader(const File *file, const std::string &vertex, const std::string &fragment, bool tree_text, std::string *out, std::string *report) {
#ifdef COAX_BOOTSTRAP_IMPORTER
  (void)file; (void)vertex; (void)fragment; (void)tree_text; (void)out; (void)report;
  fprintf(stderr, "coax: coax spirv requires the final compiler, not build-only stage0\n");
  return false;
#else
  ShaderEncodeBufs b;
  if (!b.encode(file, 0, vertex, fragment, "")) return false;
  if (tree_text) {
    std::vector<uint8_t> tbuf((size_t)b.tn * 12 + 16);
    int64_t m = SHT_format_tree({b.tree.data(), b.tn}, {nullptr, 0}, false, {tbuf.data(), (int64_t)tbuf.size()});
    out->assign((const char *)tbuf.data(), (size_t)m);
    return true;
  }
  std::vector<uint32_t> words((size_t)SH_out_words()), work((size_t)SH_work_words());
  int64_t n = SH_lower({b.tree.data(), b.tn}, {words.data(), (int64_t)words.size()}, {work.data(), (int64_t)work.size()});
  if (n < 0) {
    coax_string why = SH_reason_text((uint32_t)-n);
    error_at(file->src, {1, 1, 0}, "E0704", std::string(why.data, (size_t)why.count) + " is outside the SPIR-V lowering",
             "coax spirv --vertex/--fragment lowers the shader subset of lib/compiler/shader.coax");
    return false;
  }
  out->assign((const char *)words.data(), (size_t)n * 4);
  std::vector<uint8_t> rbuf(1u << 18);
  int64_t rn = SHT_reflect(file_ag_nodes(file), file_ag_types(file), b.st, b.wk, {work.data(), (int64_t)work.size()}, {rbuf.data(), (int64_t)rbuf.size()});
  report->assign((const char *)rbuf.data(), (size_t)rn);
  return true;
#endif
}

bool emit_wgsl_module(const File *file, const std::string &vertices, const std::string &fragments, const std::string &bindings,
                      const std::string &strip, bool tree_text, std::string *out, bool metal = false, std::string *report = nullptr,
                      const std::string &computes = "") {
#ifdef COAX_BOOTSTRAP_IMPORTER
  (void)file; (void)vertices; (void)fragments; (void)bindings; (void)strip; (void)tree_text; (void)out; (void)metal; (void)report; (void)computes;
  fprintf(stderr, "coax: coax wgsl requires the final compiler, not build-only stage0\n");
  return false;
#else
  ShaderEncodeBufs b;
  if (!b.encode(file, 1, vertices, fragments, computes)) return false;
  std::string btext;
  if (!bindings.empty()) {
    FILE *f = fopen(bindings.c_str(), "rb");
    if (!f) {
      error_at(file->src, {1, 1, 0}, "E0705", "cannot read the bindings " + bindings, "--bindings names a file of `NAME GROUP BINDING` lines");
      return false;
    }
    char buf[4096];
    size_t got;
    while ((got = fread(buf, 1, sizeof buf, f)) > 0) btext.append(buf, got);
    fclose(f);
  }
  std::vector<uint8_t> nbuf(std::max<size_t>(btext.size() * 2 + 65536, 1u << 18));
  int64_t nm = SHT_build_names(file_ag_nodes(file), b.st, b.wk, true, ag_str(strip), ag_str(btext), {nbuf.data(), (int64_t)nbuf.size()});
  coax_string names_cs{(const char *)nbuf.data(), nm};
  if (tree_text) {
    std::vector<uint8_t> tbuf((size_t)b.tn * 12 + (size_t)nm + 16);
    int64_t m = SHT_format_tree({b.tree.data(), b.tn}, names_cs, true, {tbuf.data(), (int64_t)tbuf.size()});
    out->assign((const char *)tbuf.data(), (size_t)m);
    return true;
  }
  std::vector<uint8_t> text((size_t)(metal ? MS_out_bytes() : WG_out_bytes()));
  std::vector<uint32_t> work((size_t)(metal ? MS_work_words() : WG_work_words()));
  int64_t n = metal ? MS_emit({b.tree.data(), b.tn}, names_cs, {text.data(), (int64_t)text.size()}, {work.data(), (int64_t)work.size()})
                    : WG_module({b.tree.data(), b.tn}, names_cs, {text.data(), (int64_t)text.size()}, {work.data(), (int64_t)work.size()});
  if (n < 0) {
    coax_string why = metal ? MS_reason_text((uint32_t)-n) : WG_reason_text((uint32_t)-n);
    error_at(file->src, {1, 1, 0}, metal ? "E0707" : "E0706",
             std::string(why.data, (size_t)why.count) + (metal ? " is outside the Metal graphics writer" : " is outside the WGSL writer"),
             metal ? "coax metal --vertex/--fragment writes lib/compiler/metal-shader.coax's graphics subset" : "coax wgsl writes modules as lib/compiler/wgsl.coax does");
    return false;
  }
  out->assign((const char *)text.data(), (size_t)n);
  if (metal && report) {
    n = MS_reflection({b.tree.data(), b.tn}, names_cs, {text.data(), (int64_t)text.size()}, {work.data(), (int64_t)work.size()});
    if (n < 0) {
      coax_string why = MS_reason_text((uint32_t)-n);
      error_at(file->src, {1, 1, 0}, "E0707", std::string(why.data, (size_t)why.count), "the Metal reflection must describe the complete admitted interface");
      return false;
    }
    report->assign((const char *)text.data(), (size_t)n);
  }
  return true;
#endif
}

bool emit_wgsl(const File *file, const std::string &functions, bool tree_text, std::string *out) {
#ifdef COAX_BOOTSTRAP_IMPORTER
  (void)file; (void)functions; (void)tree_text; (void)out;
  fprintf(stderr, "coax: coax wgsl requires the final compiler, not build-only stage0\n");
  return false;
#else
  ShaderEncodeBufs b;
  if (!b.encode(file, 2, functions, "", "")) return false;
  std::vector<uint8_t> nbuf(1u << 18);
  int64_t nm = SHT_build_names(file_ag_nodes(file), b.st, b.wk, false, {nullptr, 0}, {nullptr, 0}, {nbuf.data(), (int64_t)nbuf.size()});
  coax_string names_cs{(const char *)nbuf.data(), nm};
  if (tree_text) {
    std::vector<uint8_t> tbuf((size_t)b.tn * 12 + (size_t)nm + 16);
    int64_t m = SHT_format_tree({b.tree.data(), b.tn}, names_cs, true, {tbuf.data(), (int64_t)tbuf.size()});
    out->assign((const char *)tbuf.data(), (size_t)m);
    return true;
  }
  std::vector<uint8_t> text((size_t)WG_out_bytes());
  std::vector<uint32_t> work((size_t)WG_work_words());
  int64_t n = WG_emit({b.tree.data(), b.tn}, names_cs, {text.data(), (int64_t)text.size()}, {work.data(), (int64_t)work.size()});
  if (n < 0) {
    coax_string why = WG_reason_text((uint32_t)-n);
    error_at(file->src, {1, 1, 0}, "E0706", std::string(why.data, (size_t)why.count) + " is outside the WGSL writer",
             "coax wgsl writes the scalar functions of lib/compiler/wgsl.coax");
    return false;
  }
  out->assign((const char *)text.data(), (size_t)n);
  return true;
#endif
}
}  // namespace coax
#include "lex.cpp"
#include "parse.cpp"
#include <csignal>
#include <dirent.h>
namespace coax {
static coax_string drj_sv(const std::string &s) { return {s.data(), (int64_t)s.size()}; }
static coax_string drj_env(const char *n) { const char *v = n ? getenv(n) : nullptr; return v ? coax_string{v, (int64_t)strlen(v)} : coax_string{"", 0}; }
static uint64_t available_cores() { return cxhost_available_cores(); }
static bool parse_count(const char *t, uint64_t *out) {
  if (!t) return false;
  const auto r = DRJ_parse_count({t, (int64_t)strlen(t)});
  if (r.ok) *out = r.val;
  return r.ok;
}
struct JobPool {
  bool configured = false, shared = false, budget_from_env = false, inherited = false, told_wait = false, told_load = false;
  uint64_t cores = 1, reserve = 0, budget = 1, load_limit = 0, override_jobs = 0;
  std::string dir, why, command;
  std::vector<int> held;
} static g_jobs;
static JobPool &job_pool() {
  JobPool &p = g_jobs;
  if (p.configured) return p;
  p.configured = true;
  for (size_t cap = 512;; cap *= 2) {
    std::vector<uint8_t> db(cap);
    const auto c = DRJ_configure(cxhost_performance_cores(), drj_env("COAX_JOBS_RESERVE"), drj_env("COAX_JOBS_BUDGET"), drj_env("COAX_JOBS_LOAD"),
                                 drj_env("COAX_JOBS_QUIET"), isatty(STDERR_FILENO) != 0, drj_env("COAX_JOBS_DIR"), drj_env("HOME"), {db.data(), (int64_t)cap});
    if (c.overflow) continue;
    p.cores = c.cores; p.reserve = c.reserve; p.budget = c.budget; p.budget_from_env = c.budget_from_env; p.load_limit = c.load_limit;
    if (c.suppress_notices) p.told_wait = p.told_load = true;
    p.dir.assign((const char *)db.data(), (size_t)c.dir_len); break;
  }
  if (!p.dir.empty() && cxhost_mkdir_p(p.dir.c_str(), 0755) == 0 && cxhost_dir_usable(p.dir.c_str())) { p.shared = true; return p; }
  for (size_t cap = 256;; cap *= 2) {
    std::vector<uint8_t> wb(cap); const auto w = DRJ_pool_why(drj_sv(p.dir), {wb.data(), (int64_t)cap});
    if (!w.overflow) { p.why.assign((const char *)wb.data(), (size_t)w.len); break; }
  }
  return p;
}
static std::string job_path_str(bool over, uint64_t k, int64_t pid) {
  const JobPool &p = job_pool();
  for (size_t cap = p.dir.size() + 64;; cap *= 2) {
    std::vector<uint8_t> pb(cap);
    const auto r = over ? DRJ_over_path(drj_sv(p.dir), pid, {pb.data(), (int64_t)cap}) : DRJ_token_path(drj_sv(p.dir), k, {pb.data(), (int64_t)cap});
    if (!r.overflow) return std::string((const char *)pb.data(), (size_t)r.len);
  }
}
static int job_lock_file(const std::string &path) {
  JobPool &p = job_pool(); uint8_t line[512];
  const auto lr = DRJ_format_holder_line((int64_t)getpid(), (int64_t)getppid(), drj_sv(p.command), {line, 512});
  int fd = cxhost_token_try_lock(path.c_str(), line, lr.overflow ? 0 : lr.len);
  if (fd >= 0) p.held.push_back(fd);
  return fd;
}
static int job_take() {
  JobPool &p = job_pool(); if (!p.shared) return -1;
  for (uint64_t k = 0; k < p.budget; k++) { int fd = job_lock_file(job_path_str(false, k, 0)); if (fd >= 0) return fd; }
  return -1;
}
static int job_over() { return job_pool().shared ? job_lock_file(job_path_str(true, 0, (int64_t)getpid())) : -1; }
static void job_give(int fd) {
  if (fd < 0) return;
  for (size_t i = 0; i < g_jobs.held.size(); i++) if (g_jobs.held[i] == fd) { g_jobs.held.erase(g_jobs.held.begin() + (std::ptrdiff_t)i); break; }
  close(fd);
}
static void job_child(pid_t parent) {
  cxhost_die_with_parent((int32_t)parent);
  for (int fd : g_jobs.held) close(fd);
  g_jobs.held.clear(); g_jobs.inherited = g_jobs.told_wait = g_jobs.told_load = true;
}
static coax_t_DRJ_HolderSummary job_collect_holders(std::vector<coax_t_DRJ_HolderRow> *rows, std::vector<std::string> *raws) {
  JobPool &p = job_pool(); rows->clear(); raws->clear();
  if (!p.shared) return {};
  std::vector<coax_t_DRJ_RawHolder> list; raws->reserve(p.budget + 16);
  auto probe = [&](const std::string &path, bool over) -> bool {
    uint8_t buf[512]; int64_t n = cxhost_token_read_locked(path.c_str(), buf, sizeof(buf));
    if (n < 0) return false;
    raws->emplace_back((const char *)buf, (size_t)n);
    auto h = DRJ_parse_holder_line(drj_sv(raws->back())); h.is_over = over; list.push_back(h); return true;
  };
  for (uint64_t k = 0; k < p.budget; k++) probe(job_path_str(false, k, 0), false);
  if (DIR *d = opendir(p.dir.c_str())) {
    while (dirent *e = readdir(d)) {
      const auto ov = DRJ_parse_over_name({e->d_name, (int64_t)strlen(e->d_name)});
      if (ov.is_over) { std::string pt = p.dir + "/" + e->d_name; if (!probe(pt, true) && ov.pid != (int64_t)getpid()) unlink(pt.c_str()); }
    }
    closedir(d);
  }
  rows->resize(std::max<size_t>(1, list.size()));
  const auto sum = DRJ_aggregate_holders({list.data(), (int64_t)list.size()}, {rows->data(), (int64_t)rows->size()});
  rows->resize((size_t)sum.count); return sum;
}
static uint64_t job_load_milli() { return DRJ_parse_load_milli(drj_env("COAX_JOBS_LOAD_NOW"), cxhost_loadavg_milli()); }
static uint64_t job_cap(const char *sp, uint64_t most) { JobPool &p = job_pool(); return DRJ_cap(p.override_jobs, drj_env(sp), drj_env("COAX_JOBS"), p.budget, most); }
struct JobSlots {
  uint64_t cap = 1; std::vector<int32_t> slots; int over = -1;
  explicit JobSlots(uint64_t most) : cap(std::max<uint64_t>(1, most)) {}
  ~JobSlots() { for (int32_t fd : slots) job_give(fd); drop_over(); }
  void drop_over() { if (over >= 0) { unlink(job_path_str(true, 0, (int64_t)getpid()).c_str()); job_give(over); over = -1; } }
  size_t running() const { return slots.size(); }
  bool start() {
    JobPool &p = job_pool();
    const uint64_t lm = (slots.size() >= 1 && p.load_limit > 0) ? job_load_milli() : 0;
    const int64_t act = DRJ_slot_plan(cap, slots.size(), p.inherited, p.shared, p.load_limit, lm);
    if (act == 0) return false;
    if (act == 1 || act == 2 || act == 5) { slots.push_back(-1); return true; }
    if (act == 3) { int fd = job_take(); slots.push_back(fd); if (fd < 0) { over = job_over(); tell_wait(); } return true; }
    if (act == 4) { tell_load(lm); return false; }
    int fd = job_take(); if (fd < 0) { tell_wait(); return false; }
    slots.push_back(fd); return true;
  }
  void stop() {
    const auto sp = DRJ_slot_pick_stop({slots.data(), (int64_t)slots.size()});
    if (!sp.ok) return;
    if (!sp.drop_over) { job_give(slots[(size_t)sp.idx]); slots.erase(slots.begin() + (std::ptrdiff_t)sp.idx); }
    else { slots.pop_back(); drop_over(); }
  }
  void tell_wait() {
    JobPool &p = job_pool(); if (p.told_wait || !p.shared || g_json_errors) return;
    std::vector<coax_t_DRJ_HolderRow> rows; std::vector<std::string> raws; job_collect_holders(&rows, &raws); uint8_t nb[512];
    const auto nr = DRJ_format_wait_notice(p.told_wait, p.shared, g_json_errors, (int64_t)getpid(), cap, slots.size(), p.budget, {rows.data(), (int64_t)rows.size()}, {nb, sizeof(nb)});
    p.told_wait = nr.mark_told; if (nr.emit) fwrite(nb, 1, (size_t)nr.len, stderr);
  }
  void tell_load(uint64_t lm) {
    JobPool &p = job_pool(); uint8_t nb[512];
    const auto nr = DRJ_format_load_notice(p.told_load, g_json_errors, lm, p.load_limit, slots.size(), cap, {nb, sizeof(nb)});
    p.told_load = nr.mark_told; if (nr.emit) fwrite(nb, 1, (size_t)nr.len, stderr);
  }
};
static void job_status(FILE *out, bool json) {
  JobPool &p = job_pool(); std::vector<coax_t_DRJ_HolderRow> rows; std::vector<std::string> raws;
  const auto sum = job_collect_holders(&rows, &raws); const uint64_t lm = job_load_milli();
  for (size_t cap = 2048 + rows.size() * 256;; cap *= 2) {
    std::vector<uint8_t> ob(cap);
    const auto rr = DRJ_render_status(json, p.budget, p.cores, p.reserve, p.budget_from_env, sum.held_total, sum.over_total,
                                      p.shared, drj_sv(p.dir), drj_sv(p.why), lm, p.load_limit, {rows.data(), (int64_t)rows.size()}, {ob.data(), (int64_t)cap});
    if (!rr.overflow) { fwrite(ob.data(), 1, (size_t)rr.len, out); return; }
  }
}
}  // namespace coax
namespace coax::proto {
using View = std::string_view;
#include "proto_runtime.inc"
struct Result { std::string source, provenance, error, descriptor_sha256; };
static Result import_descriptor(View raw, const std::string &prefix, const std::string &compiler, bool capture_descriptor = false) {
#ifdef COAX_BOOTSTRAP_IMPORTER
  (void)raw; (void)prefix; (void)compiler; (void)capture_descriptor;
  return {{}, {}, "proto imports are disabled in the build-only stage0 compiler"};
#else
  Result result;
  try {
    const auto caps = DRP_caps();
    std::unique_ptr<uint8_t[]> rt(new uint8_t[(size_t)caps.runtime]), out(new uint8_t[(size_t)caps.output]), final_src(new uint8_t[(size_t)caps.source]);
    uint8_t sha[64];
    const auto rr = DRP_prepare_runtime({PROTO_CORE_SOURCE, (int64_t)sizeof(PROTO_CORE_SOURCE) - 1},
                                        {PROTO_MEMORY_SOURCE, (int64_t)sizeof(PROTO_MEMORY_SOURCE) - 1}, {rt.get(), caps.runtime});
    if (rr.error.count) { result.error.assign(rr.error.data, (size_t)rr.error.count); return result; }
    const coax_string rt_s{(const char *)rt.get(), rr.written}, raw_s{raw.data(), (int64_t)raw.size()}, pref_s{prefix.data(), (int64_t)prefix.size()};
    std::vector<coax_t_D_Type> types((size_t)caps.types), enums((size_t)caps.types);
    std::vector<coax_t_D_Field> fields((size_t)caps.fields);
    std::vector<coax_t_D_Value> values((size_t)caps.values);
    std::vector<coax_string> groups((size_t)caps.groups), files((size_t)caps.files), deps((size_t)caps.deps), symbols((size_t)caps.symbols);
    coax_t_DRP_Attempt att{};
    for (int64_t asz = DRP_first_arena(raw_s.count); asz > 0; asz = att.retry_arena) {
      std::unique_ptr<uint8_t[]> arena(new uint8_t[(size_t)asz]);
      att = DRP_import_attempt({types.data(), caps.types}, {enums.data(), caps.types}, {fields.data(), caps.fields}, {values.data(), caps.values},
                               {groups.data(), caps.groups}, {files.data(), caps.files}, {deps.data(), caps.deps}, {symbols.data(), caps.symbols},
                               {arena.get(), asz}, {out.get(), caps.output}, raw_s, pref_s, rt_s);
    }
    if (att.error.count) { result.error.assign(att.error.data, (size_t)att.error.count); return result; }
    const auto pkg = DRP_import_package(raw_s, pref_s, {compiler.data(), (int64_t)compiler.size()}, rt_s,
                                        {PROTO_IMPORTER_SOURCE, (int64_t)sizeof(PROTO_IMPORTER_SOURCE) - 1},
                                        {PROTO_FINGERPRINT_SOURCE, (int64_t)sizeof(PROTO_FINGERPRINT_SOURCE) - 1},
                                        {(const char *)out.get(), att.body_len}, capture_descriptor, {final_src.get(), caps.source}, {sha, 64});
    if (pkg.error.count) { result.error.assign(pkg.error.data, (size_t)pkg.error.count); return result; }
    result.source.assign((const char *)final_src.get(), (size_t)pkg.source_len);
    result.provenance.assign((const char *)final_src.get(), (size_t)pkg.provenance_len);
    if (capture_descriptor && pkg.sha_len == 64) result.descriptor_sha256.assign((const char *)sha, 64);
  } catch (const std::bad_alloc &) { result.source.clear(); result.provenance.clear(); result.error = "descriptor allocation failed"; }
  return result;
#endif
}
static Result import_file(const std::string &path, const std::string &prefix, const std::string &compiler, bool capture_descriptor = false, std::string *raw_out = nullptr) {
#ifdef COAX_BOOTSTRAP_IMPORTER
  (void)path; (void)raw_out;
  return import_descriptor({}, prefix, compiler, capture_descriptor);
#else
  const auto caps = DRP_caps();
  auto fail_io = [&](bool opened, bool over, bool io_ok) -> Result {
    for (size_t cap = 256;; cap *= 2) {
      std::vector<uint8_t> eb(cap);
      const auto rv = DRP_read_verdict(opened, over, io_ok, {path.data(), (int64_t)path.size()}, {eb.data(), (int64_t)cap});
      if (!rv.overflow) return {{}, {}, std::string((const char *)eb.data(), (size_t)rv.err_len)};
    }
  };
  FILE *file = fopen(path.c_str(), "rb");
  if (!file) return fail_io(false, false, false);
  std::string raw;
  char buffer[65536];
  size_t count;
  while ((count = fread(buffer, 1, sizeof buffer, file)) != 0) {
    if (!DRP_chunk_fits((int64_t)raw.size(), (int64_t)count, caps.descriptor)) {
      fclose(file);
      return fail_io(true, true, true);
    }
    raw.append(buffer, count);
  }
  const bool ok = !ferror(file);
  fclose(file);
  if (!ok) return fail_io(true, false, false);
  if (raw_out) *raw_out = raw;
  return import_descriptor(raw, prefix, compiler, capture_descriptor);
#endif
}
}  // namespace coax::proto
#include <csignal>
#include <deque>
#include <poll.h>
#include <sys/stat.h>

namespace coax {
static constexpr uint64_t TEST_STEPS = 20000000;
static inline coax_string vr_cstr(const std::string &s) { return {s.data(), (int64_t)s.size()}; }
static inline std::string vr_str(coax_string s) { return s.count > 0 ? std::string(s.data, (size_t)s.count) : std::string(); }

static std::string json_escape_basic(const std::string &s) {
  if (s.empty()) return {};
  std::vector<uint8_t> buf(s.size() * 6 + 8);
  return vr_str(VRR_json_escape(vr_cstr(s), {buf.data(), (int64_t)buf.size()}));
}
static bool read_record(const std::string &path, std::string *out) {
  FILE *f = fopen(path.c_str(), "rb");
  if (!f) return false;
  char buf[65536];
  size_t n;
  while ((n = fread(buf, 1, sizeof buf, f)) > 0) out->append(buf, n);
  const bool ok = !ferror(f);
  fclose(f);
  return ok;
}
static void cache_touch(const std::string &path) { utimensat(AT_FDCWD, path.c_str(), nullptr, 0); }
static bool check_cache_put(const std::string &dir, const std::string &temp, const std::string &path, uint64_t size);
static bool check_cache_disabled();

struct EvidenceClaim {
  std::string kind, name, code, message, counterexample;
  uint32_t outcome = 4;
  uint64_t cases = 0, steps = 0;
  Loc loc;
};
struct Evidence {
  std::string path;
  std::vector<EvidenceClaim> claims;
  bool mutation = false;
  uint32_t mutation_outcome = 4;
  std::string mutation_detail;
  bool infrastructure = false;
} g_evidence;
static void evidence_claim(EvidenceClaim c) {
  if (!g_evidence.path.empty()) g_evidence.claims.push_back(std::move(c));
}

struct PassedCheck {
  bool passed = false;
  uint64_t steps = 0, cases = 0, budget = 0;
  double seconds = 0;
  bool reused = false, native = false;
  std::vector<const ProcDecl *> executed, committed;
  std::vector<std::pair<std::string, CapacityRefusal>> near;
};
struct CheckReuse {
  bool on = false;
  std::string dir, prefix;
  const Source *src = nullptr;
  const std::vector<Token> *tokens = nullptr;
  size_t reused = 0, ran = 0;
} g_check_reuse;

static int64_t defaults_pending(const File *file) {
  int64_t pending = 0;
  for (const StructDecl *d : file->structs) pending += d->defaults != 2;
  return pending;
}
static void cutoff_prefill_checks(File *file, uint64_t max_steps, const std::vector<bool> &selected,
                                  std::vector<PassedCheck> *passed_out, std::vector<std::string> *keys_out);
static void cutoff_parallel_lookup(File *file, uint64_t max_steps, uint64_t start_slots, uint64_t start_containers,
                                   uint64_t start_strings, uint64_t report_magic, size_t report_fields,
                                   std::vector<bool> *prefilled, std::vector<std::vector<uint64_t>> *reports,
                                   std::vector<std::string> *keys_out);
static void cutoff_save_check_verdict(const File *file, const std::string &key, uint64_t cases, uint64_t steps,
                                      uint64_t budget, bool was_native, uint64_t delta_slots, uint64_t delta_containers,
                                      uint64_t delta_strings, const std::vector<const ProcDecl *> &executed,
                                      const std::vector<const ProcDecl *> &committed);

enum class NativeMode : uint8_t { off = 0, on = 1, compare = 2 };
static bool g_native_blocked = false;
static NativeMode native_mode() {
  const char *v = getenv("COAX_NATIVE_CHECKS");
  return (NativeMode)VRR_native_mode(g_native_blocked, v != nullptr, {v ? v : "", v ? (int64_t)strlen(v) : 0});
}
static size_t native_least() {
  const char *v = getenv("COAX_NATIVE_CHECKS"), *m = getenv("COAX_NATIVE_CHECKS_MIN");
  return (size_t)VRR_native_least(v && *v, m && *m, m && *m ? strtoull(m, nullptr, 10) : 0);
}
static std::string native_key() {
  uint8_t buf[64];
  return vr_str(VRR_native_cache_key((uint8_t)native_mode(), native_least(), {buf, sizeof buf}));
}
struct NativeResult {
  enum State : uint8_t { not_run = 0, passed = 1, trapped = 2, refused = 3, timed_out = 4, crashed = 5 } state = not_run;
  uint64_t cases = 0, fail_case = 0;
  double seconds = 0;
  int64_t line = 0;
  std::string what, path;
  std::vector<const ProcDecl *> executed, committed;
};
static std::string native_state_str(NativeResult::State s) { return vr_str(VRR_native_state_name((uint8_t)s)); }

struct NativeRun {
  const File *file = nullptr;
  std::vector<NativeResult> results;
  std::vector<bool> near_wall;
  size_t eligible = 0, passed = 0;
  double emit = 0, compile = 0, run = 0, limit = 120;
  std::string why, small;
  bool said = false;
} g_native;
static int g_native_say_fd = 2;
static EmitOptions g_native_opts;

static bool native_write(const std::string &path, const std::string &text) {
  FILE *f = fopen(path.c_str(), "wb");
  if (!f) return false;
  const bool ok = fwrite(text.data(), 1, text.size(), f) == text.size();
  return fclose(f) == 0 && ok;
}
static int native_spawn(const std::vector<std::string> &args, int out_fd, pid_t *pid_out, bool quiet_err = false) {
  std::vector<char *> argv;
  for (const std::string &a : args) argv.push_back(const_cast<char *>(a.c_str()));
  argv.push_back(nullptr);
  posix_spawn_file_actions_t actions;
  posix_spawn_file_actions_init(&actions);
  posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0);
  posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0);
  if (out_fd >= 0) {
    posix_spawn_file_actions_adddup2(&actions, out_fd, 3);
    posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0);
  } else if (quiet_err) {
    posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0);
  }
  pid_t pid = 0;
  const int rc = posix_spawnp(&pid, argv[0], &actions, nullptr, argv.data(), environ);
  posix_spawn_file_actions_destroy(&actions);
  if (rc != 0) return -1;
  *pid_out = pid;
  return 0;
}
static int native_wait(pid_t pid) {
  int status = 0;
  while (waitpid(pid, &status, 0) < 0) if (errno != EINTR) return -1;
  return status;
}

static bool vr_plan_binary(File *file, const std::vector<bool> &want, uint64_t steps, bool emit_notes, bool ignore_least,
                           NativeCheckCPlan *out_plan, std::string *why) {
  const size_t n = (size_t)file->checks.count;
  std::vector<int64_t> sids, cids;
  {
    std::unordered_set<const TypeInfo *> seen_st;
    for (const StructDecl *d : file->structs)
      if (d && d->type && !d->type->physical && seen_st.insert(d->type).second) sids.push_back(d->ck_id);
  }
  for (const CheckDecl *c : file->checks) cids.push_back(c->ck_id);
  std::vector<uint8_t> wbuf(n, 0), dom_ok(n, 1);
  for (size_t i = 0; i < n && i < want.size(); i++) wbuf[i] = want[i] ? 1 : 0;
  std::vector<NativeCheckCEntry> dom_entries(n);
  bool dom_evaluated = false;
  for (;;) {
    const auto nodes = vr_sync_nodes(file);
    const auto types = file_ag_types(file);
    const size_t nn = nodes.size() + 1;
    for (size_t pc = std::max<size_t>(nn, 64), nc = std::max<size_t>(n * 2 + 8, 16), bc = 8192;; pc *= 2, nc *= 2, bc *= 2) {
      std::vector<uint8_t> have(nn), seen(nn);
      zvec<int64_t> added(pc), oprocs(pc), ochecks(n + 1);
      zvec<coax_t_VRP_Note> notes(nc); zvec<uint8_t> bytes(bc);
      const auto r = VRP_plan_native_binary({nodes.data(), (int64_t)nodes.size()}, types, {sids.data(), (int64_t)sids.size()},
          {cids.data(), (int64_t)cids.size()}, {(const bool *)wbuf.data(), (int64_t)n}, {(const bool *)dom_ok.data(), (int64_t)n},
          emit_notes, ignore_least, (int64_t)native_least(), {(bool *)have.data(), (int64_t)nn}, {(bool *)seen.data(), (int64_t)nn},
          {added.data(), (int64_t)pc}, {oprocs.data(), (int64_t)pc}, {ochecks.data(), (int64_t)(n + 1)},
          {notes.data(), (int64_t)nc}, {bytes.data(), (int64_t)bc});
      if (r.capacity_exceeded) continue;
      if (!r.ok) { if (why) *why = vr_str(r.why); return false; }
      if (!dom_evaluated) {
        dom_evaluated = true;
        bool need_rerun = false;
        for (int64_t k = 0; k < r.check_count; k++) {
          const size_t idx = (size_t)ochecks[(size_t)k];
          CheckDecl *c = file->checks[(int32_t)idx];
          dom_entries[idx].declaration_index = (int64_t)idx;
          dom_entries[idx].check = c;
          if (c->forall && !native_check_domains_quiet(file, &dom_entries[idx], steps)) { dom_ok[idx] = 0; need_rerun = true; }
        }
        if (need_rerun) break;
      }
      if (emit_notes) {
        for (int64_t k = 0; k < r.note_count; k++) {
          const auto &nt = notes[(size_t)k];
          emit_opt_note(file->src, {(int32_t)nt.loc.line, (int32_t)nt.loc.column, (int32_t)nt.loc.offset},
                        vr_str(nt.code).c_str(), "native-checks", vr_str(nt.check_name), vr_str(nt.reason));
        }
      }
      if (out_plan) {
        NativeCheckCPlan plan;
        plan.verification_abi = 2;
        for (int64_t k = 0; k < r.proc_count; k++) plan.procedures.push_back((const ProcDecl *)file_ag_object(file, oprocs[(size_t)k]));
        for (int64_t k = 0; k < r.check_count; k++) plan.checks.push_back(std::move(dom_entries[(size_t)ochecks[(size_t)k]]));
        *out_plan = std::move(plan);
      }
      return true;
    }
  }
}
static bool native_plan(File *file, const std::vector<bool> &want, uint64_t steps, NativeCheckCPlan *out, std::string *why) {
  return vr_plan_binary(file, want, steps, false, true, out, why);
}
static void emit_native_check_notes(File *file, const std::vector<bool> &selected, uint64_t steps, bool ignore_least = false) {
  if (!g_opt_notes || !file || !file->src || native_mode() == NativeMode::off) return;
  vr_plan_binary(file, selected, steps, true, ignore_least, nullptr, nullptr);
}
static bool native_compile(const std::vector<std::string> &units, const std::string &dir, std::string *exe, std::string *why) {
  *exe = dir + "/checks";
  const char *cc = getenv("COAX_CC"), *opt = getenv("COAX_NATIVE_CHECKS_OPT");
  const std::string compiler = cc && *cc ? cc : "cc";
  const bool has_prelude = !units.empty() && units[0].rfind("/* COAX_PRELUDE_H */\n", 0) == 0;
  size_t start_u = 0;
  const std::string inc_dir = dir + "/inc", pch_dir = dir + "/pch";
  const std::string prelude_h = inc_dir + "/prelude.h", prelude_pch = pch_dir + "/prelude.h.gch";
  if (has_prelude) {
    std::error_code ec;
    std::filesystem::create_directories(inc_dir, ec);
    if (ec || !native_write(prelude_h, units[0])) { *why = "can't write the C"; return false; }
    start_u = 1;
  }
  struct TuJob { std::string source, object; bool hot; };
  std::vector<TuJob> jobs;
  jobs.reserve(units.size() - start_u);
  size_t cold_count = 0;
  for (size_t u = start_u; u < units.size(); u++) {
    const size_t idx = u - start_u;
    const std::string source = dir + "/checks" + std::to_string(idx) + ".c", object = dir + "/checks" + std::to_string(idx) + ".o";
    if (!native_write(source, units[u])) { *why = "can't write the C"; return false; }
    const bool hot = (!opt || !*opt) && units[u].rfind("/* COAX_OPT_O2 */\n", 0) == 0;
    if (!hot) cold_count++;
    jobs.push_back({source, object, hot});
  }
  enum class PchKind { none, clang, gcc };
  std::vector<pid_t> compiling;
  std::vector<std::string> objects;
  bool failed = false;
  auto spawn_tu = [&](const TuJob &j, PchKind pch) {
    const std::string level = opt && *opt ? std::string(opt) : std::string(j.hot ? "1" : "0");
    std::vector<std::string> args = {compiler, "-std=c11", "-w", "-O" + level, "-ffp-contract=off", "-fno-builtin-sin", "-fno-builtin-cos", "-pthread"};
    if (has_prelude) {
      if (pch == PchKind::clang) { args.push_back("-include-pch"); args.push_back(prelude_pch); }
      else if (pch == PchKind::gcc) { args.push_back("-I"); args.push_back(pch_dir); }
      args.push_back("-I"); args.push_back(inc_dir);
    }
    args.push_back("-c"); args.push_back("-o"); args.push_back(j.object); args.push_back(j.source);
    pid_t pid;
    if (native_spawn(args, -1, &pid) != 0) { *why = "no C compiler"; failed = true; return; }
    compiling.push_back(pid);
    objects.push_back(j.object);
  };
  for (const TuJob &j : jobs) if (j.hot && !failed) spawn_tu(j, PchKind::none);
  PchKind pch_kind = PchKind::none;
  if (!failed && has_prelude && (!opt || !*opt) && cold_count >= 4 && units[0].size() >= 131072) {
    std::error_code ec;
    std::filesystem::create_directories(pch_dir, ec);
    pid_t pch_pid;
    if (!ec && native_spawn({compiler, "-std=c11", "-w", "-O0", "-ffp-contract=off", "-fno-builtin-sin",
                             "-fno-builtin-cos", "-pthread", "-x", "c-header", prelude_h, "-o", prelude_pch}, -1, &pch_pid, true) == 0) {
      const int st = native_wait(pch_pid);
      if (st >= 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        int fd = open(prelude_pch.c_str(), O_RDONLY);
        if (fd >= 0) {
          char magic[4] = {};
          const ssize_t got = read(fd, magic, 4);
          close(fd);
          if (got == 4 && memcmp(magic, "CPCH", 4) == 0) pch_kind = PchKind::clang;
          else if (got == 4 && memcmp(magic, "gpch", 4) == 0) pch_kind = PchKind::gcc;
        }
      }
    }
  }
  for (const TuJob &j : jobs) if (!j.hot && !failed) spawn_tu(j, pch_kind);
  for (pid_t pid : compiling) {
    const int status = native_wait(pid);
    if (status < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) failed = true;
  }
  if (!failed) {
    std::vector<std::string> link = {compiler, "-pthread", "-o", *exe};
    link.insert(link.end(), objects.begin(), objects.end());
    link.push_back("-lm");
    pid_t pid;
    const int status = native_spawn(link, -1, &pid) == 0 ? native_wait(pid) : -1;
    failed = status < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0;
  }
  return !failed;
}

static void native_run(File *file, const std::vector<bool> &want, uint64_t steps, bool ignore_least = false) {
  g_native = NativeRun{};
  g_native.file = file;
  const size_t n = (size_t)file->checks.count;
  g_native.results.assign(n, NativeResult{});
  g_native.near_wall.assign(n, false);
  TimedLaps laps;
  struct Trace {
    size_t n;
    ~Trace() {
      const char *to = getenv("COAX_NATIVE_CHECKS_TRACE");
      if (!to || !*to) return;
      FILE *out = strcmp(to, "1") == 0 ? stderr : fopen(to, "a");
      if (!out) return;
      size_t states[6] = {};
      for (const NativeResult &r : g_native.results) states[r.state]++;
      const CheckDecl *first = n ? g_native.file->checks[0] : nullptr;
      fprintf(out, "coax: native checks: %zu of %zu eligible, %zu passed, %zu trapped, %zu refused, %zu timed out, %zu crashed;"
              " emit %.2f s, compile %.2f s, run %.2f s%s%s (first: %.*s)\n",
              g_native.eligible, n, states[NativeResult::passed], states[NativeResult::trapped], states[NativeResult::refused],
              states[NativeResult::timed_out], states[NativeResult::crashed], g_native.emit, g_native.compile, g_native.run,
              g_native.why.empty() && g_native.small.empty() ? "" : "; ", g_native.why.empty() ? g_native.small.c_str() : g_native.why.c_str(),
              first ? (int)first->name.count : 0, first ? first->name.data : "");
      if (out != stderr) fclose(out);
    }
  } trace{n};
  if (!ignore_least) if (const size_t least = native_least()) {
    size_t wanted = 0; bool heavy = false;
    for (size_t i = 0; i < n; i++) if (want[i]) { wanted++; heavy = heavy || file->checks[(int32_t)i]->steps || file->checks[(int32_t)i]->traversal; }
    if (wanted < least && !heavy) { g_native.small = "fewer than " + std::to_string(least) + " checks, none with #steps or #traversal: the evaluator runs them"; return; }
  }
  NativeCheckCPlan plan;
  if (!native_plan(file, want, steps, &plan, &g_native.why)) return;
  g_native.eligible = plan.checks.size();
  laps.lap("native.plan");
  if (plan.checks.empty()) { g_native.why = "no eligible check"; return; }
  EmitOptions opts = g_native_opts;
  opts.wrapping = opts.library = opts.debug_info = opts.notes = opts.metal = opts.cuda = opts.metal_compute = false;
  opts.split = 0;
  auto t0 = std::chrono::steady_clock::now();
  const char *parts_env = getenv("COAX_NATIVE_CHECKS_PARTS");
  const size_t parts = parts_env && *parts_env ? (size_t)strtoull(parts_env, nullptr, 10)
                     : (g_in_library_child ? (size_t)4 : (size_t)std::min<uint64_t>(available_cores(), 32));
  const std::vector<std::string> units = emit_check_binary_c(file, opts, plan, parts);
  g_native.emit = seconds_since(t0);
  laps.lap("native.emit");
  const char *tmp = getenv("TMPDIR");
  std::string dir = std::string(tmp && *tmp ? tmp : "/tmp") + "/coax-native-checks.XXXXXX";
  if (!mkdtemp(dir.data())) { g_native.why = "no temporary directory"; return; }
  struct Cleanup { std::string dir; ~Cleanup() { std::error_code ec; if (!getenv("COAX_NATIVE_CHECKS_KEEP")) std::filesystem::remove_all(dir, ec); } } cleanup{dir};
  t0 = std::chrono::steady_clock::now();
  std::string exe;
  const bool failed = !native_compile(units, dir, &exe, &g_native.why);
  g_native.compile = seconds_since(t0);
  laps.lap("native.compile");
  if (failed) {
    if (g_native.why.empty()) {
      g_native.why = "the C compiler failed on the check binary (a coax bug; COAX_NATIVE_CHECKS_KEEP=1 keeps it)";
      g_native.said = true;
      const std::string line = "coax: native checks: " + g_native.why + "; the evaluator runs every check (" + tree_path(file->src->units[0]->canonical) + ")\n";
      fflush(stderr);
      if (write(g_native_say_fd, line.data(), line.size()) < 0) {}
    }
    if (getenv("COAX_NATIVE_CHECKS_KEEP")) fprintf(stderr, "coax: native checks: kept in %s\n", dir.c_str());
    return;
  }
  double limit = 120;
  if (const char *s = getenv("COAX_CHECK_SECONDS")) { double v = strtod(s, nullptr); if (v > 0) limit = v; }
  g_native.limit = limit;
  t0 = std::chrono::steady_clock::now();
  const size_t rows = plan.checks.size();
  bool has_heavy_forall = false;
  for (const auto &ce : plan.checks) if (ce.case_count >= 4) { has_heavy_forall = true; break; }
  const char *jobs_env = getenv("COAX_NATIVE_CHECKS_JOBS");
  const auto wp = VRR_native_worker_plan(rows, available_cores(), g_in_library_child, jobs_env && *jobs_env,
                                         jobs_env && *jobs_env ? strtoull(jobs_env, nullptr, 10) : 0, (uint8_t)native_mode(), has_heavy_forall);
  const size_t jobs = (size_t)wp.jobs, case_threads = (size_t)wp.case_threads;
  std::set<const ProcDecl *> check_bodies;
  for (const CheckDecl *c : file->checks) if (c->proc) check_bodies.insert(c->proc);
  std::vector<uint8_t> is_cb(plan.procedures.size(), 0);
  for (size_t pi = 0; pi < plan.procedures.size(); pi++) is_cb[pi] = check_bodies.count(plan.procedures[pi]) != 0;
  struct Worker { size_t start; pid_t pid = -1; int fd = -1; int64_t current = -1; std::chrono::steady_clock::time_point began; std::string buffer; bool killed = false; NativeResult pending; };
  std::vector<Worker> workers(jobs);
  for (size_t w = 0; w < jobs; w++) workers[w].start = w;
  auto launch = [&](Worker &k) {
    k.pid = -1; k.fd = -1;
    if (k.start >= rows) return;
    int fds[2];
    if (pipe(fds) != 0) return;
    fcntl(fds[0], F_SETFD, FD_CLOEXEC);
    pid_t pid;
    if (native_spawn({exe, std::to_string(k.start), std::to_string(jobs), std::to_string(case_threads)}, fds[1], &pid) != 0) { close(fds[0]); close(fds[1]); return; }
    close(fds[1]); k.pid = pid; k.fd = fds[0]; k.current = -1; k.buffer.clear(); k.killed = false;
  };
  std::vector<int64_t> ex_ids(std::max<size_t>(plan.procedures.size(), 8)), cm_ids(std::max<size_t>(plan.procedures.size(), 8));
  auto line_in = [&](Worker &k, const std::string &line) {
    coax_t_VRR_NativeLine nl{};
    for (;; ex_ids.resize(ex_ids.size() * 2), cm_ids.resize(cm_ids.size() * 2)) {
      nl = VRR_parse_native_line(vr_cstr(line), (int64_t)plan.procedures.size(), {(const bool *)is_cb.data(), (int64_t)is_cb.size()},
                                 {ex_ids.data(), (int64_t)ex_ids.size()}, {cm_ids.data(), (int64_t)cm_ids.size()});
      if (!nl.overflow) break;
    }
    if (nl.kind == 1) { k.current = nl.row; k.began = std::chrono::steady_clock::now(); k.pending = NativeResult{}; }
    else if (nl.kind == 2 && k.current >= 0 && (size_t)k.current < rows) {
      NativeResult &out = g_native.results[(size_t)plan.checks[(size_t)k.current].declaration_index];
      out.state = NativeResult::passed; out.seconds = seconds_since(k.began); out.cases = nl.cases;
      for (int64_t ei = 0; ei < nl.exec_count; ei++) out.executed.push_back(plan.procedures[(size_t)ex_ids[(size_t)ei]]);
      for (int64_t ci = 0; ci < nl.comm_count; ci++) out.committed.push_back(plan.procedures[(size_t)cm_ids[(size_t)ci]]);
      g_native.passed++; k.start = (size_t)k.current + jobs; k.current = -1;
    } else if (nl.kind == 3) {
      k.pending.state = NativeResult::trapped; k.pending.fail_case = nl.fail_case; k.pending.line = nl.trap_line;
      k.pending.path = vr_str(nl.path); k.pending.what = vr_str(nl.what);
    } else if (nl.kind == 4) { k.pending.state = NativeResult::refused; k.pending.what = vr_str(nl.what); }
  };
  auto ended = [&](Worker &k) {
    close(k.fd); const int st = native_wait(k.pid); k.fd = -1; k.pid = -1;
    if (k.current < 0) { if (!(st >= 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0) && k.start < rows) g_native.why = "the check binary stopped between checks"; return; }
    NativeResult &out = g_native.results[(size_t)plan.checks[(size_t)k.current].declaration_index];
    out = k.pending; out.seconds = seconds_since(k.began);
    if (k.killed) out.state = NativeResult::timed_out;
    else if (out.state == NativeResult::not_run) out.state = NativeResult::crashed;
    k.start = (size_t)k.current + jobs; launch(k);
  };
  for (Worker &k : workers) launch(k);
  for (;;) {
    std::vector<pollfd> polls; std::vector<size_t> which; int wait_ms = -1;
    for (size_t w = 0; w < jobs; w++) {
      Worker &k = workers[w]; if (k.fd < 0) continue;
      polls.push_back(pollfd{k.fd, POLLIN, 0}); which.push_back(w);
      if (k.current >= 0) { const double left = limit - seconds_since(k.began); const int ms = left <= 0 ? 0 : (int)(left * 1000) + 1; if (wait_ms < 0 || ms < wait_ms) wait_ms = ms; }
    }
    if (polls.empty()) break;
    const int r = poll(polls.data(), (nfds_t)polls.size(), wait_ms);
    if (r < 0 && errno == EINTR) continue;
    if (r < 0) break;
    for (size_t j = 0; j < polls.size(); j++) {
      Worker &k = workers[which[j]];
      if (polls[j].revents == 0) {
        if (k.current >= 0 && seconds_since(k.began) >= limit) { kill(k.pid, SIGKILL); k.killed = true; ended(k); }
        continue;
      }
      char chunk[65536]; const ssize_t got = read(k.fd, chunk, sizeof chunk);
      if (got < 0 && errno == EINTR) continue;
      if (got <= 0) { ended(k); continue; }
      k.buffer.append(chunk, (size_t)got);
      for (size_t nl; (nl = k.buffer.find('\n')) != std::string::npos; k.buffer.erase(0, nl + 1)) line_in(k, k.buffer.substr(0, nl));
    }
  }
  g_native.run = seconds_since(t0); laps.lap("native.run");
  for (size_t i = 0; i < g_native.results.size(); i++) {
    const NativeResult &nr = g_native.results[i];
    if (nr.state != NativeResult::passed && nr.state != NativeResult::timed_out) continue;
    const uint64_t limit_ms = (uint64_t)(limit * 1000);
    const uint64_t used_ms = nr.state == NativeResult::timed_out ? limit_ms : std::min<uint64_t>((uint64_t)(nr.seconds * 1000), limit_ms);
    if (!capacity_near(used_ms, limit_ms)) continue;
    g_native.near_wall[i] = true;
    const CheckDecl *c = file->checks[(int32_t)i];
    CapacityDetail d; d.src = file->src; d.unit = "ms";
    d.consumers.push_back({std::string(c->forall ? "#forall" : "#test") + " '" + to_std(c->name) + "'" +
                           (nr.state == NativeResult::timed_out ? " (stopped at the limit; the evaluator ran it)" : ""), c->loc, true, used_ms, "", "", ""});
    d.fix = "make the check cheaper or split it: wall time on a shared host grows with the other jobs (COAX_CHECK_SECONDS sets the limit)";
    capacity_use("native check wall time", "E0400", used_ms, limit_ms, d);
  }
  if (g_timings.on()) { g_timings.detail["native.checks"] += (double)g_native.passed; g_timings.detail["native.eligible"] += (double)g_native.eligible; }
}
static bool native_timed_out(const File *file, size_t i) { return g_native.file == file && i < g_native.results.size() && g_native.results[i].state == NativeResult::timed_out; }
static bool native_passed(const File *file, size_t i) { return g_native.file == file && i < g_native.results.size() && g_native.results[i].state == NativeResult::passed; }
static void native_compare(const File *file, size_t i, const CheckDecl *c, const CheckOutcome &r) {
  if (native_mode() != NativeMode::compare || g_native.file != file || i >= g_native.results.size()) return;
  const NativeResult &nr = g_native.results[i];
  bool same_cov = true;
  if (nr.state == NativeResult::passed && r.passed) {
    std::set<const ProcDecl *> ne(nr.executed.begin(), nr.executed.end()), ee(r.executed.begin(), r.executed.end());
    std::set<const ProcDecl *> nc(nr.committed.begin(), nr.committed.end()), ec(r.committed.begin(), r.committed.end());
    same_cov = ne == ee && nc == ec;
  }
  const std::string verdict = vr_str(VRR_native_compare_verdict((uint8_t)nr.state, r.passed, vr_cstr(r.code), same_cov));
  const std::string ns = native_state_str(nr.state);
  if (verdict == "disagree")
    fprintf(stderr, "coax: native check disagrees: %s %s: native %s%s%s, evaluator %s%s\n", c->forall ? "#forall" : "#test",
            to_std(c->name).c_str(), ns.c_str(), nr.what.empty() ? "" : " ", nr.what.c_str(), r.passed ? "passed" : "failed ", r.passed ? "" : r.code.c_str());
  const char *report = getenv("COAX_NATIVE_CHECKS_REPORT");
  if (!report || !*report) return;
  const std::string row = "{\"file\":" + json_string(tree_path(file->src->units[0]->canonical)) + ",\"check\":" + json_string(to_std(c->name)) +
                          ",\"verdict\":\"" + verdict + "\",\"native\":\"" + ns + "\",\"native_what\":" + json_string(nr.what) +
                          ",\"evaluator\":" + (r.passed ? "\"passed\"" : json_string("failed " + r.code)) + ",\"native_seconds\":" + std::to_string(nr.seconds) + "}\n";
  const int fd = open(report, O_WRONLY | O_CREAT | O_APPEND, 0644);
  if (fd >= 0) { if (write(fd, row.data(), row.size()) < 0) {} close(fd); }
}
static void print_step_profile(const File *file, const CheckOutcome &r) {
  static constexpr size_t PROFILE_ROWS = 8;
  const uint64_t all = r.steps ? r.steps : 1;
  printf("     %12s %6s %12s %9s  procedure\n", "own steps", "share", "with calls", "calls");
  for (size_t i = 0; i < r.profile.size() && i < PROFILE_ROWS; i++) {
    const StepProfileRow &row = r.profile[i];
    std::string where = "(the check's own body)";
    if (row.proc) {
      SourcePoint at = source_point(file->src, row.proc->loc);
      where = to_std(row.proc->name) + "  " + at.path + ":" + std::to_string(at.loc.line);
    }
    printf("     %12llu %5.1f%% %12llu %9llu  %s\n", (unsigned long long)row.own, 100.0 * (double)row.own / (double)all,
           (unsigned long long)row.total, (unsigned long long)row.calls, where.c_str());
  }
  if (r.profile.size() > PROFILE_ROWS) printf("     ... %zu more procedures\n", r.profile.size() - PROFILE_ROWS);
  fflush(stdout);
}

static bool run_all_checks(File *file, uint64_t max_steps, bool verbose, std::vector<uint64_t> *steps = nullptr, int32_t *failures = nullptr,
                           std::vector<std::vector<const ProcDecl *>> *paths = nullptr, bool *unstable = nullptr,
                           const std::string *only = nullptr, int32_t *ran = nullptr, bool profile = false,
                           const std::vector<PassedCheck> *passed = nullptr, const std::vector<uint64_t> *budgets = nullptr,
                           std::vector<std::string> *cannot = nullptr, const std::vector<std::string> *cache_keys = nullptr,
                           bool native_shrunk = false) {
  bool ok = true, left_out = false;
  if (cannot) cannot->assign((size_t)file->checks.count, "");
  std::vector<const ProcDecl *> executed, committed;
  const auto run_slots0 = file->ct_memory->slots, run_cont0 = file->ct_memory->containers, run_str0 = file->ct_memory->string_bytes;
  const size_t run_frozen0 = file->frozen_values.size();
  const int64_t run_pend0 = defaults_pending(file);
  if (failures) *failures = 0;
  if (ran) *ran = 0;
  int32_t index = -1;
  for (CheckDecl *c : file->checks) {
    ++index;
    if (only && to_std(c->name).find(*only) == std::string::npos) {
      evidence_claim({c->forall ? "#forall" : "#test", to_std(c->name), "", "excluded by --only", "", EV_check(false, false, false), 0, 0, c->loc});
      continue;
    }
    if (ran) ++*ran;
    const auto slots = file->ct_memory->slots, containers = file->ct_memory->containers, strings = file->ct_memory->string_bytes;
    const auto psl0 = file->ct_memory->peak_slots, pco0 = file->ct_memory->peak_containers, pst0 = file->ct_memory->string_peak_bytes;
    const bool measure_peaks = file->ct_memory->at_peak_slots == 0 && !capacity_near(psl0, file->ct_memory->slot_limit);
    const size_t frozen0 = file->frozen_values.size();
    const int64_t pend0 = defaults_pending(file);
    const auto began = std::chrono::steady_clock::now();
    const PassedCheck *child = passed && (size_t)index < passed->size() && (*passed)[(size_t)index].passed ? &(*passed)[(size_t)index] : nullptr;
    if (child && child->reused && (slots != run_slots0 || containers != run_cont0 || strings != run_str0 || file->frozen_values.size() != run_frozen0 || pend0 != run_pend0))
      child = nullptr;
    CheckOutcome r;
    bool escalated_native = false;
    uint64_t d_slots = 0, d_cont = 0, d_str = 0;
    if (child) {
      r.passed = true; r.steps = child->steps; r.cases = child->cases; r.budget = child->budget;
      r.executed = child->executed; r.committed = child->committed; r.near = child->near;
    } else {
      if (measure_peaks) { file->ct_memory->peak_slots = slots; file->ct_memory->peak_containers = containers; file->ct_memory->string_peak_bytes = strings; }
      r = run_check(file, c, budgets ? (*budgets)[(size_t)index] : c->steps ? c->steps : max_steps, profile);
      if (measure_peaks) {
        d_slots = file->ct_memory->peak_slots > slots ? file->ct_memory->peak_slots - slots : 0;
        d_cont = file->ct_memory->peak_containers > containers ? file->ct_memory->peak_containers - containers : 0;
        d_str = file->ct_memory->string_peak_bytes > strings ? file->ct_memory->string_peak_bytes - strings : 0;
        file->ct_memory->peak_slots = std::max(psl0, file->ct_memory->peak_slots);
        file->ct_memory->peak_containers = std::max(pco0, file->ct_memory->peak_containers);
        file->ct_memory->string_peak_bytes = std::max(pst0, file->ct_memory->string_peak_bytes);
      }
      if (!r.passed && native_shrunk && native_mode() == NativeMode::on && !profile && g_evidence.path.empty()) {
        std::vector<bool> one_want((size_t)file->checks.count, false);
        one_want[(size_t)index] = true;
        native_run(file, one_want, max_steps, true);
        if (native_passed(file, (size_t)index)) {
          const NativeResult &nr = g_native.results[(size_t)index];
          r = CheckOutcome{}; r.passed = true; r.cases = nr.cases; escalated_native = true;
          const std::set<const ProcDecl *> proc_set(file->procs.begin(), file->procs.end());
          for (const ProcDecl *p : nr.executed) if (proc_set.count(p)) r.executed.push_back(p);
          for (const ProcDecl *p : nr.committed) if (proc_set.count(p)) r.committed.push_back(p);
        }
      }
    }
    native_compare(file, (size_t)index, c, r);
    const double seconds = child ? child->seconds : seconds_since(began);
    const int64_t ms = (int64_t)(seconds * 1000);
    if (g_timings.on())
      g_timings.checks.push_back({c->forall ? "#forall" : "#test", to_std(c->name), g_timings.check_phase, seconds, r.steps, r.cases, r.passed, child && child->reused});
    if (paths) paths->push_back(r.executed);
    bool steps_near = false;
    for (auto &[resource, use] : r.near) { capacity_use(resource.c_str(), "E0400", use.used, use.limit, use.detail); steps_near = steps_near || resource == "compile-time steps"; }
    if (!steps_near && r.budget && r.passed) {
      CapacityDetail d;
      if (child && capacity_near(r.steps, r.budget)) {
        d.src = file->src; d.unit = "steps";
        const std::string kind = c->forall ? "#forall" : "#test", name = to_std(c->name);
        d.consumers.push_back({kind + " '" + name + "'", c->loc, true, r.steps, "", "", ""});
        d.fix = "run coax test --only '" + name + "' for what inside the check uses the most; then do less work in it, split it, or give it a larger #steps N";
      }
      capacity_use("compile-time steps", "E0400", r.steps, r.budget, d);
    }
    if (unstable && MS_storage_changed(slots, containers, file->ct_memory->slots, file->ct_memory->containers)) *unstable = true;
    if (steps) steps->push_back(r.steps);
    executed.insert(executed.end(), r.executed.begin(), r.executed.end());
    committed.insert(committed.end(), r.committed.begin(), r.committed.end());
    const char *kind = c->forall ? "#forall" : "#test";
    const std::string name = to_std(c->name);
    evidence_claim({kind, name, r.passed ? "" : r.code, r.passed ? "" : r.message, r.counterexample,
                    EV_check(true, r.passed, !r.passed && r.code == "E0400"), r.cases, r.steps, r.passed ? c->loc : r.loc});
    if (!r.passed && cannot && MS_evaluator_cannot(false, native_passed(file, (size_t)index))) {
      std::string why = r.message.substr(0, r.message.find('\n'));
      if (why.size() > 160) why = why.substr(0, 157) + "...";
      if (r.over_budget) why = "out of steps: " + std::to_string(r.steps) + " used, its budget is " + std::to_string(r.budget);
      const auto point = source_point(file->src, r.loc);
      (*cannot)[(size_t)index] = r.code + " " + why + " at " + point.path + ":" + std::to_string(point.loc.line) + ":" + std::to_string(point.loc.col);
      left_out = true;
      continue;
    }
    const bool n_to = native_timed_out(file, (size_t)index);
    char lim_s[32] = "";
    if (n_to) snprintf(lim_s, sizeof lim_s, "%g", g_native.limit);
    if (verbose) {
      std::vector<uint8_t> lbuf(name.size() + 256);
      const coax_string ln = VRR_format_test_check_line(r.passed, c->forall, vr_cstr(name), r.cases, r.steps, r.budget, ms,
                                                        (child && child->native) || escalated_native, r.over_budget, n_to,
                                                        {lim_s, (int64_t)strlen(lim_s)}, {lbuf.data(), (int64_t)lbuf.size()});
      fwrite(ln.data, 1, (size_t)ln.count, stdout);
      fflush(stdout);
      if (profile) print_step_profile(file, r);
    }
    if (r.passed) {
      if (!child && cache_keys && (size_t)index < cache_keys->size() && !(*cache_keys)[(size_t)index].empty() && !profile && g_evidence.path.empty()) {
        if (escalated_native) {
          if ((size_t)index >= g_native.near_wall.size() || !g_native.near_wall[(size_t)index])
            cutoff_save_check_verdict(file, (*cache_keys)[(size_t)index], r.cases, 0, 0, true, 0, 0, 0, r.executed, r.committed);
        } else if (measure_peaks && file->ct_memory->slots == slots && file->ct_memory->containers == containers &&
                   file->ct_memory->string_bytes == strings && file->frozen_values.size() == frozen0 &&
                   defaults_pending(file) == pend0 && r.near.empty()) {
          const std::set<const ProcDecl *> proc_set(file->procs.begin(), file->procs.end());
          std::vector<const ProcDecl *> clean_exec, clean_com;
          for (const ProcDecl *p : r.executed) if (proc_set.count(p)) clean_exec.push_back(p);
          for (const ProcDecl *p : r.committed) if (proc_set.count(p)) clean_com.push_back(p);
          cutoff_save_check_verdict(file, (*cache_keys)[(size_t)index], r.cases, r.steps, r.budget, false, d_slots, d_cont, d_str, clean_exec, clean_com);
        }
      }
      continue;
    }
    ok = false;
    if (failures) ++*failures;
    std::string message = r.message;
    if (r.over_budget)
      message = "compile-time evaluation exceeded " + std::to_string(r.budget) + " steps, the check's budget (" +
                (c->steps ? "its own #steps" : "the file's: coax test --steps N, or #steps N on the check for its own") + ")";
    diagnostic_note(file->src, c->loc, true, "in " + std::string(kind) + " " + name);
    std::string init_line;
    if (r.has_seed_info) {
      init_line = "seed = " + std::to_string(r.fail_seed) + ", case = " + std::to_string(r.fail_case_index);
      if (!r.initial_counterexample.empty()) init_line += ": " + r.initial_counterexample;
    } else if (!r.initial_counterexample.empty()) init_line = r.initial_counterexample;
    if (!init_line.empty()) diagnostic_note(file->src, c->loc, false, "initial counterexample: " + init_line);
    if (!r.counterexample.empty()) diagnostic_note(file->src, c->loc, false, "counterexample: " + r.counterexample);
    if (!r.reproducer.empty()) diagnostic_note(file->src, c->loc, false, "reproduce with:\n" + r.reproducer);
    if (n_to)
      diagnostic_note(file->src, c->loc, false, "its native run stopped at the " + std::string(lim_s) +
                      " s wall-time limit (COAX_CHECK_SECONDS), so the evaluator ran it: this failure is the evaluator's, and the check may pass as native code on an idle host");
    if (g_json_errors && !g_diagnostics_json) {
      message += " [" + std::string(kind) + " " + name + "]";
      if (!r.counterexample.empty()) message += "; counterexample: " + r.counterexample;
    }
    if (r.capacity) capacity_refusal(*r.capacity);
    error_at(file->src, r.loc, r.code.c_str(), message, g_json_errors ? r.reproducer : "");
    if (!g_json_errors) {
      fprintf(stderr, "  note: in %s %s\n", kind, name.c_str());
      if (!init_line.empty()) fprintf(stderr, "  initial counterexample: %s\n", init_line.c_str());
      if (!r.counterexample.empty()) fprintf(stderr, "  counterexample: %s\n", r.counterexample.c_str());
      if (!r.reproducer.empty()) fprintf(stderr, "  reproduce with:\n%s\n", r.reproducer.c_str());
      if (n_to)
        fprintf(stderr, "  note: its native run stopped at the %s s wall-time limit (COAX_CHECK_SECONDS), so the evaluator ran it: this failure is the evaluator's, and the check may pass as native code on an idle host\n", lim_s);
    }
  }
  if (const auto &m = file->ct_memory) {
    CapacityDetail holders;
    if (capacity_near(m->peak_slots, m->slot_limit) && m->at_peak_slots == m->peak_slots) holders = check_slot_holders(file, m->at_peak);
    capacity_use("compile-time value slots", "E0400", m->peak_slots, m->slot_limit, holders);
  }
  if (file->authority) {
    const auto nodes = file_ag_nodes(file);
    const std::unordered_set<const ProcDecl *> exec_set(executed.begin(), executed.end()), comm_set(committed.begin(), committed.end());
    std::vector<int64_t> pids; std::vector<uint8_t> pexec, pcomm;
    for (const ProcDecl *p : file->procs) { pids.push_back(p->ck_id); pexec.push_back(exec_set.count(p) != 0); pcomm.push_back(comm_set.count(p) != 0); }
    for (size_t dc = std::max<size_t>(pids.size() + 4, 16), bc = 8192;; dc *= 2, bc *= 2) {
      zvec<coax_t_AG_Diag> diags(dc); zvec<uint8_t> tbuf(bc);
      const auto cov = VRR_admit_authority_coverage(nodes, {pids.data(), (int64_t)pids.size()}, {(const bool *)pexec.data(), (int64_t)pexec.size()},
                                                    {(const bool *)pcomm.data(), (int64_t)pcomm.size()}, ok, only != nullptr, left_out,
                                                    {diags.data(), (int64_t)dc}, {tbuf.data(), (int64_t)bc});
      if (cov.capacity_exceeded) continue;
      for (int64_t i = 0; i < cov.diag_count; i++) {
        const auto &d = diags[(size_t)i];
        error_at(file->src, {(int32_t)d.loc.line, (int32_t)d.loc.column, (int32_t)d.loc.offset},
                 vr_str(d.code).c_str(), vr_str(d.message), vr_str(d.fix));
      }
      ok = cov.ok;
      evidence_claim({"#authority", "execution coverage", cov.exec_outcome == 1 ? "E0380" : "", vr_str(cov.exec_msg), "", cov.exec_outcome, 0, 0, Loc{}});
      evidence_claim({"#authority", "commit-path coverage", cov.comm_outcome == 1 ? "E0948" : "", vr_str(cov.comm_msg), "", cov.comm_outcome, 0, 0, Loc{}});
      break;
    }
  }
  return ok;
}
static int test_command(File *file, uint64_t max_steps, const char *only, bool list, bool profile = false) {
  if (!file->checks.count) {
    fprintf(stderr, "coax: %s has no #test or #forall to run\n", file->src->path.c_str());
    return 1;
  }
  const std::string filter = only ? only : "";
  if (list) {
    for (CheckDecl *c : file->checks) {
      std::string name = to_std(c->name);
      if (!only || name.find(filter) != std::string::npos) printf("%s %s\n", c->forall ? "#forall" : "#test", name.c_str());
    }
    return 0;
  }
  int32_t failed = 0, ran = 0;
  const size_t n_checks = (size_t)file->checks.count;
  std::vector<bool> selected(n_checks, false);
  size_t total_selected = 0;
  for (size_t i = 0; i < n_checks; i++) {
    selected[i] = !only || to_std(file->checks[(int32_t)i]->name).find(filter) != std::string::npos;
    if (selected[i]) total_selected++;
  }
  std::vector<PassedCheck> prefilled;
  std::vector<std::string> cache_keys;
  if (!profile && g_evidence.path.empty() && !check_cache_disabled() && native_mode() != NativeMode::compare && total_selected > 0)
    cutoff_prefill_checks(file, max_steps, selected, &prefilled, &cache_keys);
  std::vector<bool> want(n_checks, false);
  size_t want_count = 0;
  for (size_t i = 0; i < n_checks; i++) {
    want[i] = selected[i] && (prefilled.empty() || !prefilled[i].passed);
    if (want[i]) want_count++;
  }
  g_check_reuse.ran += want_count;
  const bool native_shrunk = native_mode() == NativeMode::on && native_least() > 0 && total_selected >= native_least() && want_count > 0 && want_count < native_least();
  if (g_opt_notes && total_selected > 0) emit_native_check_notes(file, selected, max_steps, false);
  if (native_mode() != NativeMode::off && g_evidence.path.empty() && !profile && (want_count > 0 || native_mode() == NativeMode::compare)) {
    native_run(file, want, max_steps);
    if (g_opt_notes) {
      for (size_t i = 0; i < n_checks; i++) {
        if (!want[i] || i >= g_native.results.size() || g_native.results[i].state != NativeResult::refused) continue;
        CheckDecl *c = file->checks[(int32_t)i];
        const std::string cname = to_std(c->name);
        emit_opt_note(file->src, c->loc, "N0101", "native-checks", cname, "check '" + cname + "' falls back to evaluator: native binary refused (" + g_native.results[i].what + ")");
      }
    }
    if (native_mode() == NativeMode::on) {
      if (prefilled.size() != n_checks) prefilled.assign(n_checks, PassedCheck{});
      std::set<const ProcDecl *> procedures(file->procs.begin(), file->procs.end());
      for (size_t i = 0; i < n_checks; i++) {
        if (!want[i] || !native_passed(file, i)) continue;
        const NativeResult &nr = g_native.results[i];
        prefilled[i].passed = prefilled[i].native = true; prefilled[i].cases = nr.cases; prefilled[i].seconds = nr.seconds;
        for (const ProcDecl *p : nr.executed) if (procedures.count(p)) prefilled[i].executed.push_back(p);
        for (const ProcDecl *p : nr.committed) if (procedures.count(p)) prefilled[i].committed.push_back(p);
        if (i < cache_keys.size() && !cache_keys[i].empty() && (i >= g_native.near_wall.size() || !g_native.near_wall[i]))
          cutoff_save_check_verdict(file, cache_keys[i], nr.cases, 0, 0, true, 0, 0, 0, prefilled[i].executed, prefilled[i].committed);
      }
    }
    if (!g_native.why.empty() && !g_native.said) fprintf(stderr, "coax: native checks: %s; the evaluator runs every check\n", g_native.why.c_str());
  }
  const bool ok = run_all_checks(file, max_steps, true, nullptr, &failed, nullptr, nullptr, only ? &filter : nullptr, &ran, profile,
                                 prefilled.empty() ? nullptr : &prefilled, nullptr, nullptr, cache_keys.empty() ? nullptr : &cache_keys, native_shrunk);
  if (only && !ran) {
    fprintf(stderr, "coax: no check in %s has '%s' in its name (coax test --list names them)\n", file->src->path.c_str(), only);
    return 1;
  }
  std::vector<uint8_t> sbuf(filter.size() + 256);
  const coax_string sum = VRR_format_test_summary(only != nullptr, vr_cstr(filter), ran, file->checks.count, failed, file->authority, ok, {sbuf.data(), (int64_t)sbuf.size()});
  fwrite(sum.data, 1, (size_t)sum.count, stdout);
  fflush(stdout);
  return ok ? 0 : 1;
}

struct Mutant {
  Loc loc;
  std::string what;
  std::function<void()> apply, undo;
  const ProcDecl *owner = nullptr;
  bool spatial = false;
  Tok from = Tok::eof, to = Tok::eof;
  const Expr *site_expr = nullptr;
  const Stmt *site_stmt = nullptr;
  uint8_t site = 0;
};

static Mutant vr_bind_mutant(Arena *arena, const File *file, const coax_t_VRM_Mutant &vm) {
  Mutant mu;
  mu.loc = {(int32_t)vm.loc.line, (int32_t)vm.loc.column, (int32_t)vm.loc.offset};
  mu.what = vr_str(vm.what);
  mu.owner = vm.owner_proc ? (const ProcDecl *)file_ag_object(file, vm.owner_proc) : nullptr;
  mu.spatial = vm.spatial;
  mu.site = vm.site;
  void *obj = file_ag_object(file, vm.node_id);
  if (vm.action == 1) {
    auto *e = (Expr *)obj; ProcDecl *fp = e->proc, *tp = e->mutation_proc;
    mu.from = (Tok)vm.from_val; mu.to = (Tok)vm.to_val; mu.site_expr = e;
    mu.apply = [e, tp] { e->proc = tp; g_eval_mutant = {1, e->ck_id, 0, tp->ck_id, 0}; };
    mu.undo = [e, fp] { e->proc = fp; g_eval_mutant = {}; };
  } else if (vm.action == 2) {
    auto *e = (Expr *)obj; Tok fo = (Tok)vm.from_val, to_op = (Tok)vm.to_val;
    mu.site_expr = e;
    mu.apply = [e, to_op] { e->op = to_op; g_eval_mutant = {2, e->ck_id, (uint32_t)to_op, 0, 0}; };
    mu.undo = [e, fo] { e->op = fo; g_eval_mutant = {}; };
  } else if (vm.action == 3) {
    auto *e = (Expr *)obj; uint64_t fv = vm.from_val, tv = vm.to_val;
    mu.site_expr = e;
    mu.apply = [e, tv] { e->int_value = tv; g_eval_mutant = {3, e->ck_id, 0, 0, tv}; };
    mu.undo = [e, fv] { e->int_value = fv; g_eval_mutant = {}; };
  } else if (vm.action == 4) {
    auto *s = (Stmt *)obj; Expr *cond = s->expr, *neg = make<Expr>(arena);
    neg->kind = ExprKind::unary; neg->op = Tok::bang; neg->loc = cond->loc; neg->type = &T_BOOL; neg->lhs = cond;
    mu.site_stmt = s;
    mu.apply = [s, neg] { s->expr = neg; g_eval_mutant = {4, s->ck_id, 0, 0, 0}; };
    mu.undo = [s, cond] { s->expr = cond; g_eval_mutant = {}; };
  } else if (vm.action == 5) {
    auto *s = (Stmt *)obj; StmtKind k = s->kind;
    mu.site_stmt = s;
    mu.apply = [s] { s->kind = StmtKind::block; g_eval_mutant = {5, s->ck_id, 0, 0, 0}; };
    mu.undo = [s, k] { s->kind = k; g_eval_mutant = {}; };
  } else if (vm.action == 6) {
    auto *s = (Stmt *)obj; Tok fo = (Tok)vm.from_val, to_op = (Tok)vm.to_val;
    mu.site_stmt = s;
    mu.apply = [s, to_op] { s->op = to_op; g_eval_mutant = {6, s->ck_id, (uint32_t)to_op, 0, 0}; };
    mu.undo = [s, fo] { s->op = fo; g_eval_mutant = {}; };
  }
  return mu;
}

struct Mutator {
  Arena *arena = nullptr;
  std::vector<Mutant> mutants{};
  std::vector<const ProcDecl *> reached{};
  size_t spatial_eligible = 0, spatial_no_alternative = 0, spatial_unsupported = 0;
  bool invalid_spatial = false;
  const File *file_ = nullptr;
  std::vector<coax_t_AG_Node> synced_{};
  std::vector<uint8_t> rproc_{}, rtype_{};

  void ensure() {
    if (file_) return;
    file_ = ag_active_file();
    synced_ = vr_sync_nodes(file_);
    rproc_.assign(synced_.size() + 1, 0);
    rtype_.assign((size_t)file_ag_type_count(file_) + 1, 0);
  }
  void calls(const Stmt *s) {
    if (!s) return;
    ensure();
    VRM_reach_stmt({synced_.data(), (int64_t)synced_.size()}, file_ag_types(file_), s->ck_id,
                   {(bool *)rproc_.data(), (int64_t)rproc_.size()}, {(bool *)rtype_.data(), (int64_t)rtype_.size()});
    for (size_t id = 1; id < synced_.size(); id++) {
      if (!rproc_[id] || synced_[id].kind != 64u) continue;
      const auto *p = (const ProcDecl *)file_ag_object(file_, (int64_t)id);
      if (p && std::find(reached.begin(), reached.end(), p) == reached.end()) reached.push_back(p);
    }
  }
  void stmt(Stmt *s) {
    if (!s) return;
    ensure();
    for (size_t mc = 64, bc = 4096;; mc *= 2, bc *= 2) {
      zvec<coax_t_VRM_Mutant> vmuts(mc); zvec<uint8_t> bytes(bc);
      coax_t_VRM_ScanState st{}; coax_t_VRP_TextBuf tb{{bytes.data(), (int64_t)bc}, 0, false};
      if (!VRM_scan_proc_body({&st, 1}, {synced_.data(), (int64_t)synced_.size()}, file_ag_types(file_), 0, s->ck_id, {vmuts.data(), (int64_t)mc}, {&tb, 1})) continue;
      spatial_eligible += (size_t)st.spatial_eligible;
      spatial_no_alternative += (size_t)st.spatial_no_alternative;
      spatial_unsupported += (size_t)st.spatial_unsupported;
      invalid_spatial = invalid_spatial || st.invalid_spatial;
      for (int64_t i = 0; i < st.mutant_count; i++) mutants.push_back(vr_bind_mutant(arena, file_, vmuts[(size_t)i]));
      break;
    }
  }
};

struct MutationOptions {
  bool reference = false, stats = false, trace = false, root_only = false;
  uint64_t jobs = 0, shard = 0, shards = 0;
  std::vector<std::string> merge, units;
  std::string killers, changed;
  bool source_order = false, native = false;
};
struct MutantResult {
  int32_t killer = -1, done = 0;
  uint64_t invocations = 0, skipped = 0;
  uint32_t stop = 0;
};
static void publish_result(MutantResult *slot, const MutantResult &r) {
  slot->killer = r.killer; slot->invocations = r.invocations; slot->skipped = r.skipped; slot->stop = r.stop;
  __atomic_store_n(&slot->done, 1, __ATOMIC_RELEASE);
}
struct MutationRun {
  File *file;
  const std::vector<Mutant> *mutants;
  const std::vector<uint64_t> *base;
  const std::vector<std::vector<const ProcDecl *>> *paths;
  bool selective;
  const std::vector<int64_t> *hints;
  const std::vector<int64_t> *likely8, *likely_counts, *cheap;
  const std::vector<size_t> *owned;
  const MutantResult *slots;
  const std::vector<uint8_t> *cannot = nullptr;
};
static bool evaluates(const MutationRun &run, int32_t c) { return !run.cannot || !(*run.cannot)[(size_t)c]; }
static bool mutant_check_fails(File *file, CheckDecl *check, uint64_t budget, MutantResult *r) {
  const CheckOutcome outcome = run_check(file, check, budget);
  if (outcome.passed) return false;
  r->stop = VRM_stop_is_eval_limit(vr_cstr(outcome.code)) ? 2 : 1;
  return true;
}
static std::vector<int32_t> likely_order(const MutationRun &run, size_t index, size_t position) {
  const Mutant &mu = (*run.mutants)[index];
  const int64_t cc = run.file->checks.count, owner_id = mu.owner ? mu.owner->ck_id : 0;
  const int64_t hint = run.hints ? (*run.hints)[index] : -1;
  const coax_rv_s64 lk = run.likely8 ? coax_rv_s64{&(*run.likely8)[index * 8], (*run.likely_counts)[index]} : coax_rv_s64{nullptr, 0};
  std::vector<coax_t_VRM_Slot> snap; std::vector<int64_t> own_ids;
  if (run.slots && position > 0) {
    snap.resize(position); own_ids.resize(position);
    for (size_t p = 0; p < position; p++) {
      const int32_t d = __atomic_load_n(&run.slots[p].done, __ATOMIC_ACQUIRE);
      if (d) snap[p] = {run.slots[p].killer, run.slots[p].invocations, run.slots[p].skipped, run.slots[p].stop, 1};
      const ProcDecl *op = (*run.mutants)[(*run.owned)[p]].owner;
      own_ids[p] = op ? op->ck_id : 0;
    }
  }
  std::vector<uint8_t> enters((size_t)cc, 0), seen((size_t)cc, 0);
  for (int64_t c = 0; c < cc; c++) {
    const auto &pth = (*run.paths)[(size_t)c];
    enters[(size_t)c] = !mu.owner || std::find(pth.begin(), pth.end(), mu.owner) != pth.end();
  }
  std::vector<int64_t> freq((size_t)cc), later((size_t)cc), ord((size_t)cc);
  const int64_t n = VRM_likely_order(cc, owner_id, hint, lk, run.slots != nullptr, (int64_t)position,
      {own_ids.data(), (int64_t)own_ids.size()}, {snap.data(), (int64_t)snap.size()},
      {run.cheap->data(), (int64_t)run.cheap->size()}, {(const bool *)enters.data(), cc},
      {(bool *)seen.data(), cc}, {freq.data(), cc}, {later.data(), cc}, {ord.data(), cc});
  std::vector<int32_t> out((size_t)std::max<int64_t>(0, n));
  for (int64_t i = 0; i < n; i++) out[(size_t)i] = (int32_t)ord[(size_t)i];
  return out;
}
static MutantResult evaluate_mutant(const MutationRun &run, size_t index, size_t position) {
  const Mutant &mu = (*run.mutants)[index];
  File *file = run.file;
  MutantResult r;
  mu.apply();
  bool killed = false;
  if (run.cheap) {
    for (int32_t i : likely_order(run, index, position)) {
      const auto &path = (*run.paths)[(size_t)i];
      const bool entered = !mu.owner || std::find(path.begin(), path.end(), mu.owner) != path.end();
      if (!MS_scheduled(run.selective, entered, evaluates(run, i))) { ++r.skipped; continue; }
      ++r.invocations;
      if (mutant_check_fails(file, file->checks[i], MS_mutant_budget((*run.base)[(size_t)i], file->checks[i]->steps), &r)) { r.killer = i; break; }
    }
    mu.undo(); r.done = 1; return r;
  }
  int64_t hint = run.hints ? (*run.hints)[index] : -1;
  if (hint >= 0 && hint < file->checks.count) {
    const auto &path = (*run.paths)[(size_t)hint];
    const bool entered = !mu.owner || std::find(path.begin(), path.end(), mu.owner) != path.end();
    if (MS_scheduled(run.selective, entered, evaluates(run, (int32_t)hint))) {
      ++r.invocations;
      killed = mutant_check_fails(file, file->checks[(int32_t)hint], MS_mutant_budget((*run.base)[(size_t)hint], file->checks[(int32_t)hint]->steps), &r);
      if (killed) r.killer = (int32_t)hint;
    } else hint = -1;
  } else hint = -1;
  for (int32_t i = 0; i < file->checks.count && !killed; i++) {
    if (i == hint) continue;
    const auto &path = (*run.paths)[(size_t)i];
    const bool entered = !mu.owner || std::find(path.begin(), path.end(), mu.owner) != path.end();
    if (!MS_scheduled(run.selective, entered, evaluates(run, i))) { ++r.skipped; continue; }
    ++r.invocations;
    killed = mutant_check_fails(file, file->checks[i], MS_mutant_budget((*run.base)[(size_t)i], file->checks[i]->steps), &r);
    if (killed) r.killer = i;
  }
  mu.undo(); r.done = 1; return r;
}

static uint64_t check_jobs() { return job_cap("COAX_CHECK_JOBS", available_cores()); }

struct ReuseIndex {
  enum : uint8_t { NONE = 0, SIG = 1, EXEC = 2, FULL = 3 };
  struct LineSum { uint64_t lane[4] = {}; void add(const LineSum &o) { for (int i = 0; i < 4; i++) lane[i] += o.lane[i]; } };
  struct Item {
    int32_t first = 0, last = -1, sig_last = -1, unit = -1;
    std::string name, id, full, sig;
    bool named = false, proc = false, check = false, run = false, sig_run = false;
    std::vector<int32_t> uses, sig_uses;
    LineSum line[3];
    uint8_t lines = 0;
  };
  const Source *src = nullptr;
  const std::vector<Token> *tokens = nullptr;
  std::vector<Item> items;
  std::vector<coax_t_VRR_ReuseItem> vrr_items;
  std::vector<int64_t> uses_starts, uses_counts, uses_flat, sig_starts, sig_counts, sig_flat;
  std::string global, why;
  std::map<const ProcDecl *, std::string> proc_id;
  std::map<std::string, const ProcDecl *> proc_by_id;
  std::map<const ProcDecl *, int32_t> proc_item;
  std::map<const CheckDecl *, int32_t> check_item;

  static void put(std::string &out, const Token &t) {
    out += (char)t.kind;
    auto str = [&](Str s) { uint32_t n = (uint32_t)s.count; out.append((const char *)&n, sizeof n); out.append(s.data, (size_t)s.count); };
    str(t.text);
    if (t.kind == Tok::int_lit || t.kind == Tok::float_lit || t.kind == Tok::string_lit) {
      out.append((const char *)&t.int_value, sizeof t.int_value);
      out.append((const char *)&t.float_value, sizeof t.float_value);
      out += (char)t.float_bits;
      str(t.string_value);
    }
  }
  std::string digest(int32_t first, int32_t last) const {
    std::string bytes;
    for (int32_t k = first; k <= last; k++) put(bytes, (*tokens)[(size_t)k]);
    return debug_source_hash(bytes);
  }
  const std::string &full_digest(int32_t k) { Item &it = items[(size_t)k]; if (it.full.empty()) it.full = digest(it.first, it.last); return it.full; }
  const std::string &sig_digest(int32_t k) { Item &it = items[(size_t)k]; if (it.sig.empty()) it.sig = digest(it.first, it.sig_last); return it.sig; }
  int32_t item_at(int32_t offset) const {
    size_t lo = 0, hi = items.size();
    while (lo < hi) { size_t mid = (lo + hi) / 2; if ((*tokens)[(size_t)items[mid].first].loc.offset <= offset) lo = mid + 1; else hi = mid; }
    if (lo == 0) return -1;
    const Item &it = items[lo - 1];
    return offset <= (*tokens)[(size_t)it.last].loc.offset ? (int32_t)(lo - 1) : -1;
  }

  bool build(const File *file) {
    const std::vector<Token> &tk = *tokens;
    std::vector<std::pair<int32_t, int32_t>> starts;
    for (size_t u = 0; u < src->units.size(); u++) starts.push_back({src->units[u]->begin, (int32_t)u});
    std::sort(starts.begin(), starts.end());
    auto unit_of = [&](int32_t offset) -> int32_t {
      auto at = std::upper_bound(starts.begin(), starts.end(), std::make_pair(offset, INT32_MAX));
      if (at == starts.begin()) return -1;
      const int32_t u = (at - 1)->second;
      return offset < src->units[(size_t)u]->end ? u : -1;
    };
    const size_t tn = tk.size();
    std::vector<uint8_t> t_kinds(tn), t_flags(tn);
    std::vector<int64_t> t_offs(tn), t_units(tn);
    for (size_t i = 0; i < tn; i++) {
      t_kinds[i] = (uint8_t)tk[i].kind;
      t_offs[i] = tk[i].loc.offset;
      t_units[i] = unit_of(tk[i].loc.offset);
      t_flags[i] = ((tk[i].kind == Tok::directive && (str_eq(tk[i].text, "test") || str_eq(tk[i].text, "forall"))) ? 1u : 0u) |
                   ((tk[i].kind == Tok::directive && str_eq(tk[i].text, "run")) ? 2u : 0u);
    }
    std::vector<coax_t_VRR_ReuseItem> split_out(tn + 1);
    const auto sr = VRR_split_reuse_items({t_kinds.data(), (int64_t)tn}, {t_offs.data(), (int64_t)tn}, {t_units.data(), (int64_t)tn},
                                          {t_flags.data(), (int64_t)tn}, {split_out.data(), (int64_t)split_out.size()});
    if (!sr.ok) { why = vr_str(sr.why); return false; }
    items.resize((size_t)sr.count);
    for (int64_t k = 0; k < sr.count; k++) {
      const auto &si = split_out[(size_t)k];
      Item &it = items[(size_t)k];
      it.first = (int32_t)si.first; it.last = (int32_t)si.last; it.unit = (int32_t)si.unit;
      it.named = si.named; it.check = si.check; it.run = si.has_run;
      if (it.named) it.name = to_std(tk[(size_t)it.first].text);
    }
    std::vector<const void *> owner(items.size(), nullptr);
    auto claim = [&](const void *decl, Loc loc, const Str *name) -> int32_t {
      const int32_t k = item_at(loc.offset);
      if (k < 0) { why = "a declaration outside every item"; return -1; }
      if (owner[(size_t)k] && owner[(size_t)k] != decl) { why = "two declarations in one item"; return -1; }
      owner[(size_t)k] = decl;
      if (name && (!items[(size_t)k].named || items[(size_t)k].name != to_std(*name))) {
        why = "an item that doesn't spell its declaration's name (" + to_std(*name) + " vs " +
              (items[(size_t)k].named ? items[(size_t)k].name : std::string("<unnamed:") + to_std(tk[(size_t)items[(size_t)k].first].text) + ">") + ")";
        return -1;
      }
      return k;
    };
    auto procedure = [&](const ProcDecl *p) -> bool {
      const int32_t k = claim(p, p->loc, &p->name);
      if (k < 0) return false;
      Item &it = items[(size_t)k];
      if (p->foreign || !p->body) return true;
      int32_t close = it.last;
      if (tk[(size_t)close].kind == Tok::semicolon) close--;
      if (close <= it.first || tk[(size_t)close].kind != Tok::rbrace) return true;
      int depth = 0;
      for (int32_t t = close; t > it.first; t--) {
        const Tok kind = tk[(size_t)t].kind;
        if (kind == Tok::rparen || kind == Tok::rbracket || kind == Tok::rbrace) depth++;
        else if (kind == Tok::lparen || kind == Tok::lbracket || kind == Tok::lbrace) depth--;
        if (depth == 0) {
          if (kind == Tok::lbrace && p->body->loc.offset >= tk[(size_t)t].loc.offset && p->body->loc.offset <= tk[(size_t)close].loc.offset) { it.proc = true; it.sig_last = t - 1; }
          break;
        }
      }
      return true;
    };
    for (const StructDecl *d : file->structs) if (!d->origin && !is_builtin_meta_struct(d) && claim(d, d->loc, &d->name) < 0) return false;
    for (const StructDecl *d : file->generic_structs) if (claim(d, d->loc, &d->name) < 0) return false;
    for (const EnumDecl *d : file->enums) if (claim(d, d->loc, &d->name) < 0) return false;
    for (const UnionDecl *d : file->unions) if (claim(d, d->loc, &d->name) < 0) return false;
    for (const ConstDecl *d : file->constants) if (claim(d, d->loc, &d->name) < 0) return false;
    for (const ProcDecl *p : file->procs) if (!p->origin && !procedure(p)) return false;
    for (const ProcDecl *p : file->generics) if (!procedure(p)) return false;
    std::vector<const CheckDecl *> item_check(items.size(), nullptr);
    for (const CheckDecl *c : file->checks) {
      const int32_t k = claim(c->proc ? (const void *)c->proc : (const void *)c, c->loc, nullptr);
      if (k < 0) return false;
      if (!items[(size_t)k].check) { why = "a check outside a check item"; return false; }
      check_item[c] = k; item_check[(size_t)k] = c;
    }
    std::map<std::pair<int32_t, std::string>, int32_t> seen;
    std::unordered_map<std::string_view, std::vector<int32_t>> by_name;
    std::vector<std::string> unit_paths;
    for (const auto &unit : src->units) unit_paths.push_back(tree_path(unit->canonical));
    for (size_t k = 0; k < items.size(); k++) {
      Item &it = items[k];
      if (!it.named && !it.check) continue;
      std::string name = it.named ? it.name : "#check";
      if (it.check && item_check[k]) { const CheckDecl *c = item_check[k]; name = std::string(c->forall ? "#forall " : "#test ") + to_std(c->name); }
      const int32_t ordinal = seen[{it.unit, name}]++;
      it.id = (it.unit < 0 ? std::string("?") : unit_paths[(size_t)it.unit]) + "\x1f" + name + "\x1f" + std::to_string(ordinal);
      if (it.id.find('\n') != std::string::npos) it.id.clear();
      if (it.named) by_name[std::string_view(it.name)].push_back((int32_t)k);
    }
    burst(items.size(), 64, [&](size_t begin, size_t end, unsigned) {
      for (size_t k = begin; k < end; k++) {
        Item &it = items[k];
        auto names = [&](int32_t last, std::vector<int32_t> *out) {
          for (int32_t t = it.first; t <= last; t++) {
            if (tk[(size_t)t].kind != Tok::ident) continue;
            auto at = by_name.find(std::string_view(tk[(size_t)t].text.data, (size_t)tk[(size_t)t].text.count));
            if (at != by_name.end()) out->insert(out->end(), at->second.begin(), at->second.end());
          }
          std::sort(out->begin(), out->end()); out->erase(std::unique(out->begin(), out->end()), out->end());
        };
        names(it.last, &it.uses);
        if (it.proc) names(it.sig_last, &it.sig_uses);
        for (int32_t t = it.first; it.proc && t <= it.sig_last; t++) it.sig_run = it.sig_run || (tk[(size_t)t].kind == Tok::directive && str_eq(tk[(size_t)t].text, "run"));
      }
    });
    vrr_items.resize(items.size()); uses_starts.resize(items.size()); uses_counts.resize(items.size()); sig_starts.resize(items.size()); sig_counts.resize(items.size());
    for (size_t k = 0; k < items.size(); k++) {
      const Item &it = items[k];
      vrr_items[k] = {it.first, it.last, it.sig_last, it.unit, it.named, it.proc, it.check, it.run, it.sig_run};
      uses_starts[k] = (int64_t)uses_flat.size(); uses_counts[k] = (int64_t)it.uses.size();
      for (int32_t u : it.uses) uses_flat.push_back(u);
      sig_starts[k] = (int64_t)sig_flat.size(); sig_counts[k] = (int64_t)it.sig_uses.size();
      for (int32_t s : it.sig_uses) sig_flat.push_back(s);
    }
    for (const ProcDecl *p : file->procs) {
      const ProcDecl *base = p->origin ? p->origin : p;
      const int32_t k = item_at(base->loc.offset);
      if (k < 0 || items[(size_t)k].id.empty()) continue;
      std::string id = items[(size_t)k].id + "\x1f" + (p->origin ? to_std(p->key) : std::string());
      if (id.find('\n') != std::string::npos) continue;
      proc_item[p] = k; proc_id[p] = id; proc_by_id[id] = p;
    }
    std::string bytes;
    for (const std::string &path : unit_paths) bytes += path + "\n";
    for (const Item &it : items) {
      if (it.named || it.check) continue;
      bytes += "\x1e" + std::to_string(it.unit) + "\n";
      for (int32_t t = it.first; t <= it.last; t++) put(bytes, tk[(size_t)t]);
    }
    global = debug_source_hash(bytes);
    if (global.empty()) { why = "no hash in this compiler"; return false; }
    line_ready.reset(new std::atomic<uint8_t>[items.size()]);
    for (size_t k = 0; k < items.size(); k++) line_ready[k].store(0, std::memory_order_relaxed);
    return true;
  }

  std::unique_ptr<std::atomic<uint8_t>[]> line_ready;
  std::mutex line_locks[64];
  bool line_sum(int32_t k, uint8_t m, LineSum *out) {
    Item &it = items[(size_t)k]; const int at = m - SIG;
    if (!(line_ready[(size_t)k].load(std::memory_order_acquire) >> at & 1)) {
      std::lock_guard<std::mutex> held(line_locks[(size_t)k % 64]);
      if (!(it.lines >> at & 1)) {
        const std::string hex = debug_source_hash(std::string(m == SIG ? "S\t" : m == EXEC ? "E\t" : "F\t") + it.id + "\t" + (m == SIG ? sig_digest(k) : full_digest(k)) + "\n");
        if (hex.size() != 64) return false;
        for (int lane = 0; lane < 4; lane++) it.line[at].lane[lane] = strtoull(hex.substr((size_t)lane * 16, 16).c_str(), nullptr, 16);
        it.lines |= (uint8_t)(1 << at);
      }
      line_ready[(size_t)k].store(it.lines, std::memory_order_release);
    }
    *out = it.line[at];
    return true;
  }
  struct Scratch { std::vector<uint8_t> mode, in_ran; std::vector<int64_t> work, reached; };
  std::string key(int32_t check, const std::vector<int32_t> &ran, const std::string &head, Scratch *scratch) {
    const size_t ic = items.size();
    scratch->mode.resize(ic); scratch->in_ran.resize(ic);
    if (scratch->work.size() < ic * 4 + 8) scratch->work.resize(ic * 4 + 8);
    scratch->reached.resize(ic + 1);
    std::vector<int64_t> ran64(ran.begin(), ran.end());
    int64_t rn = -1;
    for (;; scratch->work.resize(scratch->work.size() * 2)) {
      rn = VRR_reuse_closure({vrr_items.data(), (int64_t)ic}, check, {ran64.data(), (int64_t)ran64.size()},
                             {uses_starts.data(), (int64_t)ic}, {uses_counts.data(), (int64_t)ic}, {uses_flat.data(), (int64_t)uses_flat.size()},
                             {sig_starts.data(), (int64_t)ic}, {sig_counts.data(), (int64_t)ic}, {sig_flat.data(), (int64_t)sig_flat.size()},
                             {scratch->mode.data(), (int64_t)ic}, {(bool *)scratch->in_ran.data(), (int64_t)ic},
                             {scratch->work.data(), (int64_t)scratch->work.size()}, {scratch->reached.data(), (int64_t)scratch->reached.size()});
      if (rn >= 0) break;
    }
    LineSum sum, line;
    for (int64_t i = 0; i < rn; i++) {
      const int32_t r = (int32_t)scratch->reached[(size_t)i];
      if (items[(size_t)r].id.empty() || !line_sum(r, scratch->mode[(size_t)r], &line)) return "";
      sum.add(line);
    }
    std::vector<uint8_t> kbuf(head.size() + global.size() + items[(size_t)check].id.size() + 256);
    const coax_string ki = VRR_format_reuse_key_input(vr_cstr(head), vr_cstr(global), vr_cstr(items[(size_t)check].id), rn,
                                                      sum.lane[0], sum.lane[1], sum.lane[2], sum.lane[3], {kbuf.data(), (int64_t)kbuf.size()});
    return debug_source_hash(vr_str(ki));
  }
};
struct NearWriter {
  std::string out;
  void u(uint64_t v) { out.append((const char *)&v, sizeof v); }
  void s(const std::string &v) { u(v.size()); out += v; }
};
struct NearReader {
  const std::string &in; size_t at = 0; bool ok = true;
  uint64_t u() { uint64_t v = 0; if (in.size() - at < sizeof v) { ok = false; return 0; } memcpy(&v, in.data() + at, sizeof v); at += sizeof v; return v; }
  std::string s() { const uint64_t n = u(); if (!ok || n > in.size() - at) { ok = false; return ""; } std::string v = in.substr(at, (size_t)n); at += (size_t)n; return v; }
};
template <class Place>
static bool near_write(const std::vector<std::pair<std::string, CapacityRefusal>> &near, std::string *out, Place place) {
  NearWriter w; w.u(near.size());
  for (const auto &[resource, r] : near) {
    w.s(resource); w.s(r.resource); w.u(r.used); w.u(r.limit); w.s(r.detail.unit); w.s(r.detail.fix); w.u(r.detail.consumers.size());
    for (const CapacityConsumer &c : r.detail.consumers) { w.s(c.what); w.u(c.amount); w.u(c.has_loc); if (c.has_loc && !place(c.loc, &w)) return false; }
  }
  *out = std::move(w.out); return true;
}
template <class Locate>
static bool near_read(const std::string &bytes, const Source *src, std::vector<std::pair<std::string, CapacityRefusal>> *near, Locate locate) {
  NearReader r{bytes}; const uint64_t n = r.u();
  if (!r.ok || n > 8) return false;
  near->clear();
  for (uint64_t i = 0; i < n; i++) {
    std::string resource = r.s(); CapacityRefusal c; c.resource = r.s(); c.used = r.u(); c.limit = r.u();
    c.detail.src = src; c.detail.unit = r.s(); c.detail.fix = r.s();
    const uint64_t consumers = r.u();
    if (!r.ok || consumers > CAPACITY_TOP) return false;
    for (uint64_t k = 0; k < consumers; k++) {
      CapacityConsumer v; v.what = r.s(); v.amount = r.u(); v.has_loc = r.u() != 0;
      if (v.has_loc && !locate(r, &v.loc)) return false;
      c.detail.consumers.push_back(std::move(v));
    }
    if (!r.ok) return false;
    near->push_back({std::move(resource), std::move(c)});
  }
  return r.ok && r.at == bytes.size();
}

struct ReuseRecord {
  enum { STEPS, CASES, BUDGET, SECONDS, PEAK_SLOTS, PEAK_CONTAINERS, PEAK_STRINGS, END_SLOTS, END_CONTAINERS, END_STRINGS, NUMBERS };
  struct Entry { std::string key; uint64_t numbers[NUMBERS] = {}; std::vector<uint32_t> ran, committed; std::string near; };
  std::map<std::string, Entry> entries;
  std::vector<std::string> table;
  std::unordered_map<std::string, uint32_t> places;
  uint32_t place(const std::string &id) {
    if (places.size() != table.size()) { places.clear(); for (size_t i = 0; i < table.size(); i++) places.emplace(table[i], (uint32_t)i); }
    const auto at = places.find(id); if (at != places.end()) return at->second;
    table.push_back(id); places.emplace(id, (uint32_t)table.size() - 1); return (uint32_t)table.size() - 1;
  }
  void load(const std::string &path) {
    std::string text;
    if (!read_record(path, &text) || text.compare(0, 20, "coax.check-reuse.v3\n") != 0) return;
    cache_touch(path);
    const char *data = text.data();
    for (size_t at = 20; at < text.size();) {
      const size_t end = text.find('\n', at); if (end == std::string::npos) break;
      const size_t from = at; at = end + 1;
      if (end - from >= 2 && data[from] == 'p' && data[from + 1] == '\t') { table.emplace_back(data + from + 2, end - from - 2); continue; }
      if (end - from < 2 || data[from] != 'c' || data[from + 1] != '\t') return;
      size_t field[5 + NUMBERS][2], count = 0;
      for (size_t s = from + 2;;) {
        const void *found = memchr(data + s, '\t', end - s);
        const size_t tab = found ? (size_t)((const char *)found - data) : end;
        if (count == 5 + NUMBERS) return;
        field[count][0] = s; field[count++][1] = tab;
        if (tab == end) break;
        s = tab + 1;
      }
      if (count != 5 + NUMBERS) return;
      auto text_of = [&](size_t f) { return std::string(data + field[f][0], field[f][1] - field[f][0]); };
      Entry e; e.key = text_of(1);
      const std::string hx = text_of(4 + NUMBERS);
      std::vector<uint8_t> dbuf(hx.size() / 2 + 1); coax_string dstr{};
      if (!VRR_hex_decode(vr_cstr(hx), {dbuf.data(), (int64_t)dbuf.size()}, {&dstr, 1})) return;
      e.near = vr_str(dstr);
      for (size_t i = 0; i < NUMBERS; i++) e.numbers[i] = strtoull(text_of(2 + i).c_str(), nullptr, 10);
      auto parse_list = [&](size_t f, std::vector<uint32_t> *dst) -> bool {
        for (size_t s = field[f][0], stop = field[f][1]; s < stop;) {
          uint64_t idx = 0; size_t d = s;
          while (d < stop && data[d] >= '0' && data[d] <= '9' && idx < table.size()) idx = idx * 10 + (uint64_t)(data[d++] - '0');
          if (idx >= table.size()) return false;
          dst->push_back((uint32_t)idx);
          while (d < stop && data[d] != ',') d++;
          s = d + 1;
        }
        return true;
      };
      if (!parse_list(2 + NUMBERS, &e.ran) || !parse_list(3 + NUMBERS, &e.committed)) return;
      entries[text_of(0)] = std::move(e);
    }
  }
  bool save(const std::string &dir, const std::string &path) const {
    std::vector<int32_t> remap(this->table.size(), -1); size_t next_id = 0;
    std::string tbl, rows;
    auto append_list = [&](const std::vector<uint32_t> &src) {
      for (size_t i = 0; i < src.size(); i++) {
        const uint32_t old_idx = src[i]; int32_t mapped = remap[old_idx];
        if (mapped < 0) { mapped = (int32_t)next_id++; remap[old_idx] = mapped; tbl += "p\t" + this->table[old_idx] + "\n"; }
        if (i) rows.push_back(',');
        rows += std::to_string(mapped);
      }
    };
    for (const auto &[check, e] : entries) {
      rows += "c\t" + check + "\t" + e.key;
      for (uint64_t v : e.numbers) rows += "\t" + std::to_string(v);
      rows += "\t"; append_list(e.ran); rows += "\t"; append_list(e.committed);
      std::vector<uint8_t> hbuf(e.near.size() * 2 + 1);
      rows += "\t" + vr_str(VRR_hex_encode(vr_cstr(e.near), {hbuf.data(), (int64_t)hbuf.size()})) + "\n";
    }
    std::error_code ec; std::filesystem::create_directories(dir, ec);
    const std::string temp = dir + "/." + path.substr(path.rfind('/') + 1) + "." + std::to_string(getpid());
    const std::string text = "coax.check-reuse.v3\n" + tbl + rows;
    if (!native_write(temp, text)) { unlink(temp.c_str()); return false; }
    return check_cache_put(dir, temp, path, text.size());
  }
};
static bool parallel_checks(File *file, uint64_t max_steps, std::vector<PassedCheck> *out, std::map<std::string, double> *times) {
  const size_t n = (size_t)file->checks.count;
  auto sequential = [](const std::string &why) { g_timings.parallel = "sequential: " + why; return false; };
  if (n < 2) return sequential("fewer than two checks");
  if (!g_evidence.path.empty()) return sequential("an --evidence record");
  const uint64_t jobs = std::min<uint64_t>(check_jobs(), n);
  if (jobs < 2) return sequential("one job");
  CtMemory &memory = *file->ct_memory;
  uint64_t slots = memory.slots, containers = memory.containers, strings = memory.string_bytes;
  size_t frozen = file->frozen_values.size();
  int64_t pending = defaults_pending(file);
  enum { MAGIC, PASSED, STEPS, CASES, BUDGET, SECONDS, PEAK_SLOTS, PEAK_CONTAINERS, PEAK_STRINGS,
         END_SLOTS, END_CONTAINERS, END_STRINGS, SHARED, DIAGNOSTICS, NEAR_BYTES, EXECUTED, COMMITTED, FIELDS };
  static constexpr uint64_t REPORT = 0x636f61782d636b34ULL;
  struct Child { pid_t pid; int fd; size_t index; std::string bytes; };
  std::vector<Child> running;
  std::vector<std::vector<uint64_t>> reports(n);
  bool broken = false;
  std::vector<size_t> order(n);
  std::vector<double> known(n, 1e300);
  for (size_t i = 0; i < n; i++) { order[i] = i; auto at = times->find(to_std(file->checks[(int32_t)i]->name)); if (at != times->end()) known[i] = at->second; }
  std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) { return known[a] > known[b]; });
  std::vector<bool> prefilled(n, false);
  TimedLaps laps;
  ReuseIndex index; ReuseRecord record; std::string record_path, head; std::vector<std::string> check_ids(n);
  const bool reuse = g_check_reuse.on && g_check_reuse.tokens && !g_check_reuse.prefix.empty() &&
                     (index.src = g_check_reuse.src, index.tokens = g_check_reuse.tokens, index.build(file));
  if (getenv("COAX_CHECK_REUSE_DEBUG") && g_check_reuse.on && !index.why.empty()) fprintf(stderr, "check reuse off: %s\n", index.why.c_str());
  std::vector<std::vector<std::pair<std::string, CapacityRefusal>>> nears(n);
  auto raw_place = [](Loc loc, NearWriter *w) { w->u((uint32_t)loc.line); w->u((uint32_t)loc.col); w->u((uint32_t)loc.offset); return true; };
  auto raw_locate = [](NearReader &r, Loc *loc) { loc->line = (int32_t)r.u(); loc->col = (int32_t)r.u(); loc->offset = (int32_t)r.u(); return r.ok; };
  std::map<std::string, int32_t> item_by_id;
  auto record_place = [&](Loc loc, NearWriter *w) {
    const int32_t k = index.item_at(loc.offset);
    if (k < 0 || index.items[(size_t)k].id.empty()) return false;
    const ReuseIndex::Item &it = index.items[(size_t)k];
    for (int32_t t = it.first; t <= it.last; t++) {
      const Loc &at = (*index.tokens)[(size_t)t].loc;
      if (at.offset != loc.offset) continue;
      if (at.line != loc.line || at.col != loc.col) return false;
      w->s(it.id); w->s(index.full_digest(k)); w->u((uint64_t)(t - it.first)); return true;
    }
    return false;
  };
  auto record_locate = [&](NearReader &r, Loc *loc) {
    const std::string id = r.s(), digest = r.s(); const uint64_t token = r.u();
    if (!r.ok) return false;
    if (item_by_id.empty()) for (size_t k = 0; k < index.items.size(); k++) if (!index.items[k].id.empty()) item_by_id.emplace(index.items[k].id, (int32_t)k);
    const auto at = item_by_id.find(id);
    if (at == item_by_id.end() || index.full_digest(at->second) != digest) return false;
    const ReuseIndex::Item &it = index.items[(size_t)at->second];
    if (token > (uint64_t)(it.last - it.first)) return false;
    *loc = (*index.tokens)[(size_t)it.first + (size_t)token].loc; return true;
  };
  if (reuse) {
    head = g_check_reuse.prefix + "start\t" + std::to_string(slots) + " " + std::to_string(containers) + " " + std::to_string(strings) + " " +
           std::to_string(frozen) + " " + std::to_string(pending) + " limits " + std::to_string(memory.slot_limit) + " " +
           std::to_string(memory.container_limit) + " " + std::to_string(CB_string_live_limit()) + " steps " + std::to_string(max_steps) + "\n";
    record_path = g_check_reuse.dir + "/" + debug_source_hash("coax.check-reuse-record.v3\n" + tree_path(g_check_reuse.src->units[0]->canonical) + "\n" + g_check_reuse.prefix);
    record.load(record_path);
    struct Candidate { int32_t item = -1; bool same = false; std::vector<const ProcDecl *> procs, committed; };
    std::vector<Candidate> candidates(n);
    std::vector<const ProcDecl *> named(record.table.size(), nullptr);
    std::vector<int32_t> named_item(record.table.size(), -1);
    burst(record.table.size(), 256, [&](size_t begin, size_t end, unsigned) {
      for (size_t t = begin; t < end; t++) {
        const auto p = index.proc_by_id.find(record.table[t]);
        if (p != index.proc_by_id.end()) { named[t] = p->second; named_item[t] = index.proc_item.find(p->second)->second; }
      }
    });
    std::vector<ReuseIndex::Scratch> scratch(burst_threads(n, 8));
    burst(n, 8, [&](size_t begin, size_t end, unsigned worker) {
      for (size_t i = begin; i < end; i++) {
        const auto at = index.check_item.find(file->checks[(int32_t)i]);
        if (at == index.check_item.end() || index.items[(size_t)at->second].id.empty()) continue;
        Candidate &c = candidates[i]; c.item = at->second;
        check_ids[i] = debug_source_hash(index.items[(size_t)at->second].id);
        const auto e = record.entries.find(check_ids[i]);
        if (e == record.entries.end()) continue;
        std::vector<int32_t> ran; bool known_all = true;
        for (const uint32_t t : e->second.ran) { if (!named[t]) { known_all = false; break; } c.procs.push_back(named[t]); ran.push_back(named_item[t]); }
        for (const uint32_t t : e->second.committed) { if (!known_all || !named[t]) { known_all = false; break; } c.committed.push_back(named[t]); }
        c.same = known_all && index.key(at->second, ran, head, &scratch[worker]) == e->second.key;
      }
    });
    for (size_t i = 0; i < n; i++) {
      if (!candidates[i].same) continue;
      const auto e = record.entries.find(check_ids[i]);
      const auto &procs = candidates[i].procs, &coms = candidates[i].committed;
      if (!e->second.near.empty() && !near_read(e->second.near, file->src, &nears[i], record_locate)) { nears[i].clear(); continue; }
      const uint64_t *v = e->second.numbers;
      std::vector<uint64_t> report(FIELDS + procs.size() + coms.size(), 0);
      report[MAGIC] = REPORT; report[PASSED] = 1; report[STEPS] = v[ReuseRecord::STEPS]; report[CASES] = v[ReuseRecord::CASES]; report[BUDGET] = v[ReuseRecord::BUDGET];
      report[PEAK_SLOTS] = v[ReuseRecord::PEAK_SLOTS]; report[PEAK_CONTAINERS] = v[ReuseRecord::PEAK_CONTAINERS]; report[PEAK_STRINGS] = v[ReuseRecord::PEAK_STRINGS];
      report[END_SLOTS] = v[ReuseRecord::END_SLOTS]; report[END_CONTAINERS] = v[ReuseRecord::END_CONTAINERS]; report[END_STRINGS] = v[ReuseRecord::END_STRINGS];
      report[EXECUTED] = procs.size(); report[COMMITTED] = coms.size();
      for (size_t k = 0; k < procs.size(); k++) report[FIELDS + k] = (uint64_t)(uintptr_t)procs[k];
      for (size_t k = 0; k < coms.size(); k++) report[FIELDS + procs.size() + k] = (uint64_t)(uintptr_t)coms[k];
      reports[i] = std::move(report); prefilled[i] = true; g_check_reuse.reused++;
    }
  }
  const std::vector<bool> from_reuse_record = prefilled;
  std::vector<std::string> cutoff_keys;
  cutoff_parallel_lookup(file, max_steps, slots, containers, strings, REPORT, FIELDS, &prefilled, &reports, &cutoff_keys);
  const std::vector<bool> was_cached = prefilled;
  laps.lap("authority.reuse");
  if (g_check_reuse.on) g_check_reuse.ran += n - (size_t)std::count(prefilled.begin(), prefilled.end(), true);
  std::vector<bool> native(n, false);
  const uint64_t start_slots = slots, start_containers = containers, start_strings = strings;
  auto fill_native_report = [&](size_t i) {
    const NativeResult &nr = g_native.results[i];
    std::vector<uint64_t> rep(FIELDS + nr.executed.size() + nr.committed.size(), 0);
    rep[MAGIC] = REPORT; rep[PASSED] = 1; rep[CASES] = nr.cases; memcpy(&rep[SECONDS], &nr.seconds, sizeof nr.seconds);
    rep[PEAK_SLOTS] = rep[END_SLOTS] = slots; rep[PEAK_CONTAINERS] = rep[END_CONTAINERS] = containers; rep[PEAK_STRINGS] = rep[END_STRINGS] = strings;
    rep[EXECUTED] = nr.executed.size(); rep[COMMITTED] = nr.committed.size();
    for (size_t k = 0; k < nr.executed.size(); k++) rep[FIELDS + k] = (uint64_t)(uintptr_t)nr.executed[k];
    for (size_t k = 0; k < nr.committed.size(); k++) rep[FIELDS + nr.executed.size() + k] = (uint64_t)(uintptr_t)nr.committed[k];
    reports[i] = std::move(rep);
  };
  if (native_mode() != NativeMode::off) {
    std::vector<bool> want(n); size_t want_count = 0;
    for (size_t i = 0; i < n; i++) { want[i] = !prefilled[i]; if (want[i]) want_count++; }
    if (want_count > 0 || native_mode() == NativeMode::compare) {
      native_run(file, want, max_steps);
      frozen = file->frozen_values.size(); pending = defaults_pending(file);
      slots = memory.slots; containers = memory.containers; strings = memory.string_bytes;
      for (size_t i = 0; native_mode() == NativeMode::on && i < n; i++) if (native_passed(file, i)) { fill_native_report(i); prefilled[i] = native[i] = true; }
    }
    laps.lap("authority.native");
  }
  size_t next = 0; fflush(stdout); fflush(stderr);
  const pid_t parent = getpid();
  auto start = [&](size_t idx) -> bool {
    if (prefilled[idx]) return true;
    int pipe_fds[2]; if (pipe(pipe_fds) != 0) return false;
    pid_t pid = fork(); if (pid < 0) { close(pipe_fds[0]); close(pipe_fds[1]); return false; }
    if (pid == 0) {
      close(pipe_fds[0]); job_child(parent);
      int null = open("/dev/null", O_WRONLY); if (null >= 0) { dup2(null, 1); dup2(null, 2); }
      memory.reset_peaks(); CheckDecl *c = file->checks[(int32_t)idx];
      const auto began = std::chrono::steady_clock::now();
      CheckOutcome r = run_check(file, c, c->steps ? c->steps : max_steps, false);
      const double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - began).count();
      std::string near; near_write(r.near, &near, raw_place);
      std::vector<uint64_t> rep(FIELDS + r.executed.size() + r.committed.size() + (near.size() + 7) / 8);
      uint64_t sbits; memcpy(&sbits, &secs, sizeof sbits);
      rep[MAGIC] = REPORT; rep[PASSED] = r.passed; rep[STEPS] = r.steps; rep[CASES] = r.cases; rep[BUDGET] = r.budget; rep[SECONDS] = sbits;
      rep[PEAK_SLOTS] = memory.peak_slots; rep[PEAK_CONTAINERS] = memory.peak_containers; rep[PEAK_STRINGS] = memory.string_peak_bytes;
      rep[END_SLOTS] = memory.slots; rep[END_CONTAINERS] = memory.containers; rep[END_STRINGS] = memory.string_bytes;
      rep[SHARED] = file->frozen_values.size() != frozen || defaults_pending(file) != pending;
      rep[DIAGNOSTICS] = capacity_near(memory.peak_slots, memory.slot_limit) || capacity_near(memory.peak_containers, memory.container_limit) || capacity_near(memory.string_peak_bytes, CB_string_live_limit());
      rep[NEAR_BYTES] = near.size(); rep[EXECUTED] = r.executed.size(); rep[COMMITTED] = r.committed.size();
      for (size_t i = 0; i < r.executed.size(); i++) rep[FIELDS + i] = (uint64_t)(uintptr_t)r.executed[i];
      for (size_t i = 0; i < r.committed.size(); i++) rep[FIELDS + r.executed.size() + i] = (uint64_t)(uintptr_t)r.committed[i];
      if (!near.empty()) memcpy(&rep[FIELDS + r.executed.size() + r.committed.size()], near.data(), near.size());
      const char *at = (const char *)rep.data(); size_t left = rep.size() * sizeof(uint64_t);
      while (left) { ssize_t w = write(pipe_fds[1], at, left); if (w < 0 && errno == EINTR) continue; if (w <= 0) _exit(1); at += w; left -= (size_t)w; }
      _exit(0);
    }
    close(pipe_fds[1]); running.push_back({pid, pipe_fds[0], idx, {}}); return true;
  };
  JobSlots workers(jobs);
  while (!broken && (next < n || !running.empty())) {
    while (next < n && prefilled[order[next]]) next++;
    while (next < n && workers.start()) { if (!start(order[next++])) { workers.stop(); broken = true; break; } while (next < n && prefilled[order[next]]) next++; }
    if (broken || running.empty()) break;
    std::vector<pollfd> fds; for (const Child &c : running) fds.push_back({c.fd, POLLIN, 0});
    if (poll(fds.data(), fds.size(), next < n && workers.running() < jobs ? 250 : -1) < 0) { if (errno == EINTR) continue; broken = true; break; }
    for (size_t k = running.size(); k-- > 0;) {
      if (!(fds[k].revents & (POLLIN | POLLHUP | POLLERR))) continue;
      Child &c = running[k]; char buffer[65536]; ssize_t got = read(c.fd, buffer, sizeof buffer);
      if (got < 0 && errno == EINTR) continue;
      if (got > 0) { c.bytes.append(buffer, (size_t)got); continue; }
      close(c.fd); int status = 0; while (waitpid(c.pid, &status, 0) < 0 && errno == EINTR) {}
      if (WIFEXITED(status) && WEXITSTATUS(status) == 0 && c.bytes.size() % sizeof(uint64_t) == 0 && c.bytes.size() >= FIELDS * sizeof(uint64_t)) {
        std::vector<uint64_t> rep(c.bytes.size() / sizeof(uint64_t)); memcpy(rep.data(), c.bytes.data(), c.bytes.size());
        const size_t ptrs = rep[EXECUTED] + rep[COMMITTED];
        if (rep[MAGIC] == REPORT && rep[EXECUTED] <= rep.size() - FIELDS && rep[COMMITTED] <= rep.size() - FIELDS - rep[EXECUTED] && (rep[NEAR_BYTES] + 7) / 8 == rep.size() - FIELDS - ptrs) {
          const std::string near((const char *)&rep[FIELDS + ptrs], (size_t)rep[NEAR_BYTES]);
          if (near.empty() || near_read(near, file->src, &nears[c.index], raw_locate)) { rep.resize(FIELDS + ptrs); reports[c.index] = std::move(rep); }
          else nears[c.index].clear();
        }
      }
      running.erase(running.begin() + (std::ptrdiff_t)k); workers.stop();
    }
  }
  if (broken) { for (Child &c : running) { kill(c.pid, SIGKILL); close(c.fd); int st; waitpid(c.pid, &st, 0); } return sequential("a child process could not start"); }
  laps.lap("authority.run");
  if (native_mode() == NativeMode::on && native_least() > 0 && n >= native_least()) {
    std::vector<bool> retry_want(n, false); bool any_retry = false;
    for (size_t i = 0; i < n; i++) if (!was_cached[i] && !native[i] && !reports[i].empty() && !reports[i][PASSED]) { retry_want[i] = any_retry = true; }
    if (any_retry) {
      native_run(file, retry_want, max_steps, true);
      frozen = file->frozen_values.size(); pending = defaults_pending(file); slots = memory.slots; containers = memory.containers; strings = memory.string_bytes;
      for (size_t i = 0; i < n; i++) if (retry_want[i] && native_passed(file, i)) { fill_native_report(i); nears[i].clear(); native[i] = true; }
    }
  }
  if (reuse) {
    ReuseRecord kept; kept.table = record.table; bool changed = false;
    struct PendingRec { size_t i; int32_t check_k; ReuseRecord::Entry entry; std::vector<int32_t> ran; };
    std::vector<PendingRec> pend;
    for (size_t i = 0; i < n; i++) {
      if (check_ids[i].empty()) continue;
      const auto old = record.entries.find(check_ids[i]);
      const auto &rep = reports[i];
      if (from_reuse_record[i] || rep.empty() || !rep[PASSED] || rep[SHARED] || rep[DIAGNOSTICS]) { if (old != record.entries.end()) kept.entries[check_ids[i]] = old->second; continue; }
      PendingRec rec{i, index.check_item[file->checks[(int32_t)i]], {}, {}};
      const size_t exec_n = rep[EXECUTED], com_n = rep[COMMITTED];
      bool named = true;
      for (size_t k = 0; k < exec_n; k++) { const auto *p = (const ProcDecl *)(uintptr_t)rep[FIELDS + k]; const auto id = index.proc_id.find(p); if (id == index.proc_id.end()) { named = false; break; } rec.entry.ran.push_back(kept.place(id->second)); rec.ran.push_back(index.proc_item[p]); }
      for (size_t k = 0; named && k < com_n; k++) { const auto *p = (const ProcDecl *)(uintptr_t)rep[FIELDS + exec_n + k]; const auto id = index.proc_id.find(p); if (id == index.proc_id.end()) { named = false; break; } rec.entry.committed.push_back(kept.place(id->second)); }
      if (!named || (!nears[i].empty() && !near_write(nears[i], &rec.entry.near, record_place))) { if (old != record.entries.end()) kept.entries[check_ids[i]] = old->second; continue; }
      pend.push_back(std::move(rec));
    }
    if (!pend.empty()) {
      std::vector<ReuseIndex::Scratch> scratches(burst_threads(pend.size(), 16));
      burst(pend.size(), 16, [&](size_t begin, size_t end, unsigned worker) { for (size_t idx = begin; idx < end; idx++) pend[idx].entry.key = index.key(pend[idx].check_k, pend[idx].ran, head, &scratches[worker]); });
      const size_t from[ReuseRecord::NUMBERS] = {STEPS, CASES, BUDGET, SECONDS, PEAK_SLOTS, PEAK_CONTAINERS, PEAK_STRINGS, END_SLOTS, END_CONTAINERS, END_STRINGS};
      for (auto &rec : pend) {
        const size_t i = rec.i;
        if (rec.entry.key.empty()) { const auto old = record.entries.find(check_ids[i]); if (old != record.entries.end()) kept.entries[check_ids[i]] = old->second; continue; }
        for (size_t k = 0; k < ReuseRecord::NUMBERS; k++) rec.entry.numbers[k] = reports[i][from[k]];
        if (native[i]) { rec.entry.numbers[ReuseRecord::PEAK_SLOTS] = rec.entry.numbers[ReuseRecord::END_SLOTS] = start_slots; rec.entry.numbers[ReuseRecord::PEAK_CONTAINERS] = rec.entry.numbers[ReuseRecord::END_CONTAINERS] = start_containers; rec.entry.numbers[ReuseRecord::PEAK_STRINGS] = rec.entry.numbers[ReuseRecord::END_STRINGS] = start_strings; }
        kept.entries[check_ids[i]] = std::move(rec.entry); changed = true;
      }
    }
    if (changed || kept.entries.size() != record.entries.size()) kept.save(g_check_reuse.dir, record_path);
  }
  laps.lap("authority.record");
  times->clear();
  std::vector<coax_t_VRR_ParallelReport> vreps(n);
  for (size_t i = 0; i < n; i++) {
    if (reports[i].empty()) continue;
    const auto &rep = reports[i];
    double secs; memcpy(&secs, &rep[SECONDS], sizeof secs);
    (*times)[to_std(file->checks[(int32_t)i]->name)] = secs;
    vreps[i] = {true, rep[PASSED] != 0, rep[SHARED] != 0, rep[DIAGNOSTICS] != 0, !nears[i].empty(), was_cached[i],
                rep[PEAK_SLOTS], rep[PEAK_CONTAINERS], rep[PEAK_STRINGS], rep[END_SLOTS], rep[END_CONTAINERS], rep[END_STRINGS]};
  }
  std::vector<uint8_t> accepted(n, 0);
  const auto adm = VRR_admit_parallel_reports({vreps.data(), (int64_t)n}, (int64_t)slots, (int64_t)containers, (int64_t)strings,
      (int64_t)start_slots, (int64_t)start_containers, (int64_t)start_strings, (int64_t)memory.slot_limit, (int64_t)memory.container_limit,
      (int64_t)CB_string_live_limit(), {(bool *)accepted.data(), (int64_t)n});
  if (!adm.ok) return sequential(vr_str(adm.why));
  std::set<const ProcDecl *> procedures(file->procs.begin(), file->procs.end());
  out->assign(n, PassedCheck{});
  for (size_t i = 0; i < n; i++) {
    if (!accepted[i]) continue;
    const auto &rep = reports[i];
    PassedCheck &passed = (*out)[i];
    passed.near = nears[i]; passed.passed = true; passed.steps = rep[STEPS]; passed.cases = rep[CASES]; passed.budget = rep[BUDGET];
    memcpy(&passed.seconds, &rep[SECONDS], sizeof passed.seconds);
    passed.reused = prefilled[i] && !native[i]; passed.native = native[i];
    const size_t exec_n = rep[EXECUTED], com_n = rep[COMMITTED];
    for (size_t k = 0; k < exec_n; k++) { const auto *p = (const ProcDecl *)(uintptr_t)rep[FIELDS + k]; if (procedures.count(p)) passed.executed.push_back(p); }
    for (size_t k = 0; k < com_n; k++) { const auto *p = (const ProcDecl *)(uintptr_t)rep[FIELDS + exec_n + k]; if (procedures.count(p)) passed.committed.push_back(p); }
    if (!was_cached[i] && i < cutoff_keys.size() && !cutoff_keys[i].empty() && nears[i].empty() &&
        !(native[i] && i < g_native.near_wall.size() && g_native.near_wall[i]) &&
        (native[i] || (rep[END_SLOTS] == slots && rep[END_CONTAINERS] == containers && rep[END_STRINGS] == strings))) {
      const uint64_t dsl = native[i] ? 0 : (rep[PEAK_SLOTS] > slots ? rep[PEAK_SLOTS] - slots : 0);
      const uint64_t dco = native[i] ? 0 : (rep[PEAK_CONTAINERS] > containers ? rep[PEAK_CONTAINERS] - containers : 0);
      const uint64_t dst = native[i] ? 0 : (rep[PEAK_STRINGS] > strings ? rep[PEAK_STRINGS] - strings : 0);
      cutoff_save_check_verdict(file, cutoff_keys[i], rep[CASES], rep[STEPS], rep[BUDGET], native[i], dsl, dco, dst, passed.executed, passed.committed);
    }
  }
  g_timings.parallel = "parallel: " + std::to_string(n) + " checks, " + std::to_string(jobs) + " jobs";
  return true;
}
struct ChunkedMutant { size_t position = 0; std::vector<int32_t> order; std::vector<uint8_t> scheduled; size_t first_chunk = 0, chunks = 0; };
struct MutationChunk { size_t mutant; uint32_t begin, end; uint64_t cost; };
struct ChunkSlot { int64_t fail; uint32_t stop; int32_t done; };
struct MutationWork { std::vector<ChunkedMutant> chunked; std::vector<MutationChunk> chunks; std::vector<uint64_t> items; };

static bool mutant_enters(const MutationRun &run, const Mutant &mu, int32_t check) {
  const auto &path = (*run.paths)[(size_t)check];
  return !mu.owner || std::find(path.begin(), path.end(), mu.owner) != path.end();
}
static uint64_t mutant_budget(const MutationRun &run, int32_t check) {
  return MS_mutant_budget((*run.base)[(size_t)check], run.file->checks[check]->steps);
}
static std::vector<int32_t> chunk_order(const MutationRun &run, size_t index) {
  if (run.cheap) { MutationRun fixed = run; fixed.slots = nullptr; return likely_order(fixed, index, 0); }
  const Mutant &mu = (*run.mutants)[index];
  const int32_t count = run.file->checks.count;
  int64_t hint = run.hints ? (*run.hints)[index] : -1;
  if (hint < 0 || hint >= count || !MS_scheduled(run.selective, mutant_enters(run, mu, (int32_t)hint), evaluates(run, (int32_t)hint))) hint = -1;
  std::vector<int32_t> order;
  if (hint >= 0) order.push_back((int32_t)hint);
  for (int32_t i = 0; i < count; i++) if (i != hint) order.push_back(i);
  return order;
}
static uint64_t vr_env_count(const char *name) {
  const char *v = getenv(name); uint64_t n = 0;
  return v && *v && VRM_parse_count({v, (int64_t)strlen(v)}, {&n, 1}) ? n : 0;
}
static MutationWork plan_work(const MutationRun &run, const std::vector<size_t> &owned, const std::vector<uint8_t> &chunked, uint64_t workers) {
  MutationWork work;
  auto cost = [&](int32_t c) { return std::max<uint64_t>(1, (*run.base)[(size_t)c]); };
  uint64_t heaviest = 0, total = 0;
  for (size_t k = 0; k < owned.size(); k++) {
    if (!chunked[owned[k]]) continue;
    ChunkedMutant cm; cm.position = k; cm.order = chunk_order(run, owned[k]);
    const Mutant &mu = (*run.mutants)[owned[k]];
    for (int32_t c : cm.order) {
      const bool runs = MS_scheduled(run.selective, mutant_enters(run, mu, c), evaluates(run, c));
      cm.scheduled.push_back(runs);
      if (runs) { heaviest = std::max(heaviest, cost(c)); total = total > UINT64_MAX - cost(c) ? UINT64_MAX : total + cost(c); }
    }
    work.chunked.push_back(std::move(cm));
  }
  const uint64_t target = MS_chunk_target(heaviest, total, workers), fixed = vr_env_count("COAX_MUTATE_CHUNK_CHECKS");
  for (size_t m = 0; m < work.chunked.size(); m++) {
    ChunkedMutant &cm = work.chunked[m]; cm.first_chunk = work.chunks.size();
    uint32_t begin = 0; uint64_t held = 0, checks = 0;
    for (uint32_t p = 0; p < (uint32_t)cm.order.size(); p++) {
      if (!cm.scheduled[p]) continue;
      const uint64_t next = cost(cm.order[p]);
      if (MS_chunk_cut(held, checks, next, target, fixed)) { work.chunks.push_back({m, begin, p, held}); begin = p; held = checks = 0; }
      held += next; checks++;
    }
    if (checks) work.chunks.push_back({m, begin, (uint32_t)cm.order.size(), held});
    cm.chunks = work.chunks.size() - cm.first_chunk;
  }
  for (uint64_t j = 0; j < work.chunks.size(); j++) work.items.push_back(j);
  std::stable_sort(work.items.begin(), work.items.end(), [&](uint64_t a, uint64_t b) { return work.chunks[a].cost > work.chunks[b].cost; });
  std::vector<uint8_t> in_chunks(owned.size(), 0);
  for (const ChunkedMutant &cm : work.chunked) in_chunks[cm.position] = 1;
  for (size_t k = 0; k < owned.size(); k++) if (!in_chunks[k]) work.items.push_back(work.chunks.size() + k);
  return work;
}
static void run_chunk(const MutationRun &run, const MutationWork &work, size_t j, ChunkSlot *slot, uint64_t *known) {
  const MutationChunk &c = work.chunks[j]; const ChunkedMutant &cm = work.chunked[c.mutant];
  const Mutant &mu = (*run.mutants)[(*run.owned)[cm.position]];
  int64_t fail = -1; uint32_t stop = 0;
  if (MS_chunk_runs(__atomic_load_n(known, __ATOMIC_ACQUIRE), c.begin)) {
    mu.apply();
    for (uint32_t p = c.begin; p < c.end; p++) {
      if (!MS_chunk_runs(__atomic_load_n(known, __ATOMIC_ACQUIRE), p)) break;
      if (!cm.scheduled[p]) continue;
      const int32_t check = cm.order[p]; MutantResult r;
      if (!mutant_check_fails(run.file, run.file->checks[check], mutant_budget(run, check), &r)) continue;
      fail = p; stop = r.stop;
      uint64_t seen = __atomic_load_n(known, __ATOMIC_ACQUIRE);
      while ((uint64_t)p < seen && !__atomic_compare_exchange_n(known, &seen, (uint64_t)p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
      break;
    }
    mu.undo();
  }
  slot->fail = fail; slot->stop = stop; __atomic_store_n(&slot->done, 1, __ATOMIC_RELEASE);
}
static MutantResult chunked_result(const ChunkedMutant &cm, const ChunkSlot *slots) {
  MutantResult r; int64_t first = -1;
  for (size_t j = cm.first_chunk; j < cm.first_chunk + cm.chunks; j++) {
    if (!__atomic_load_n(&slots[j].done, __ATOMIC_ACQUIRE)) return r;
    if (slots[j].fail >= 0 && (first < 0 || slots[j].fail < first)) { first = slots[j].fail; r.stop = slots[j].stop; }
  }
  const size_t through = first < 0 ? cm.order.size() : (size_t)first + 1;
  for (size_t p = 0; p < through; p++) (cm.scheduled[p] ? r.invocations : r.skipped)++;
  r.killer = first < 0 ? -1 : cm.order[(size_t)first]; r.done = 1;
  return r;
}
static bool evaluate_work(MutationRun run, const std::vector<size_t> &owned, const MutationWork &work, uint64_t workers, std::vector<MutantResult> *results) {
  const size_t nchunks = work.chunks.size(), nchunked = work.chunked.size();
  const size_t bytes = 64 + owned.size() * sizeof(MutantResult) + nchunks * sizeof(ChunkSlot) + nchunked * sizeof(uint64_t);
  void *shared = workers > 1 ? mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0) : MAP_FAILED;
  std::vector<uint64_t> local;
  const bool forked = shared != MAP_FAILED;
  if (!forked) { local.assign((bytes + 7) / 8, 0); shared = local.data(); }
  auto *next = new (shared) std::atomic<uint64_t>(0);
  auto *slots = (MutantResult *)((char *)shared + 64);
  auto *chunk_slots = (ChunkSlot *)(slots + owned.size());
  auto *known = (uint64_t *)(chunk_slots + nchunks);
  for (size_t k = 0; k < owned.size(); k++) new (&slots[k]) MutantResult();
  for (size_t j = 0; j < nchunks; j++) chunk_slots[j] = ChunkSlot{-1, 0, 0};
  for (size_t m = 0; m < nchunked; m++) known[m] = UINT64_MAX;
  run.owned = &owned; run.slots = slots;
  auto run_item = [&](uint64_t item) {
    if (item < nchunks) run_chunk(run, work, (size_t)item, &chunk_slots[item], &known[work.chunks[item].mutant]);
    else { const size_t k = (size_t)(item - nchunks); publish_result(&slots[k], evaluate_mutant(run, owned[k], k)); }
  };
  std::vector<pid_t> pids; std::string failure;
  if (forked) {
    fflush(stdout); fflush(stderr);
    std::vector<pid_t> live; const pid_t parent = getpid(); JobSlots slots_held(workers); const size_t items = work.items.size();
    auto start_worker = [&]() -> bool {
      pid_t pid = fork();
      if (pid == 0) { job_child(parent); for (;;) { if (getppid() != parent) _exit(1); uint64_t k = next->fetch_add(1); if (k >= items) break; run_item(work.items[k]); } _exit(0); }
      if (pid < 0) return false;
      pids.push_back(pid); live.push_back(pid); return true;
    };
    auto reap = [&](pid_t pid, int status) {
      for (size_t i = 0; i < live.size(); i++) if (live[i] == pid) { live.erase(live.begin() + (std::ptrdiff_t)i); break; }
      slots_held.stop();
      if (failure.empty() && !(WIFEXITED(status) && WEXITSTATUS(status) == 0))
        failure = WIFSIGNALED(status) ? "terminated by signal " + std::to_string(WTERMSIG(status)) : "exited with status " + std::to_string(WEXITSTATUS(status));
    };
    bool can_fork = true;
    for (;;) {
      while (can_fork && live.size() < workers && next->load() < items && slots_held.start()) if (!start_worker()) { slots_held.stop(); can_fork = false; }
      if (live.empty()) break;
      const bool may_grow = can_fork && live.size() < workers && next->load() < items;
      bool ended = false;
      for (size_t i = live.size(); i-- > 0;) {
        int status = 0; pid_t pid = waitpid(live[i], &status, may_grow ? WNOHANG : 0);
        if (pid < 0 && errno == EINTR) { ended = true; break; }
        if (pid == live[i] || pid < 0) { reap(live[i], pid < 0 ? 0 : status); ended = true; if (!may_grow) break; }
      }
      if (!ended && may_grow) poll(nullptr, 0, 250);
    }
  }
  if (!forked || pids.empty()) for (uint64_t item : work.items) run_item(item);
  for (const ChunkedMutant &cm : work.chunked) slots[cm.position] = chunked_result(cm, chunk_slots);
  bool ok = true;
  for (size_t k = 0; k < owned.size(); k++) {
    if (!slots[k].done) {
      if (ok) {
        const Mutant &mu = (*run.mutants)[owned[k]]; auto point = source_point(run.file->src, diagnostic_loc(run.file->src, mu.loc));
        fprintf(stderr, "coax: a mutation worker %s; mutant %zu (%s:%d:%d: %s) did not finish\n",
                failure.empty() ? "stopped early" : failure.c_str(), owned[k], point.path.c_str(), point.loc.line, point.loc.col, mu.what.c_str());
      }
      ok = false; continue;
    }
    (*results)[owned[k]] = slots[k];
  }
  if (forked) munmap(shared, bytes);
  return ok;
}
static bool git_output(const std::string &dir, const std::vector<std::string> &args, std::string *out) {
  std::vector<std::string> all = {"git", "-C", dir}; all.insert(all.end(), args.begin(), args.end());
  std::vector<char *> argv; for (auto &a : all) argv.push_back((char *)a.c_str()); argv.push_back(nullptr);
  int fds[2]; if (pipe(fds) != 0) return false;
  posix_spawn_file_actions_t actions; posix_spawn_file_actions_init(&actions);
  posix_spawn_file_actions_adddup2(&actions, fds[1], 1);
  posix_spawn_file_actions_addclose(&actions, fds[0]);
  posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0);
  pid_t pid = 0; const int failed = posix_spawnp(&pid, "git", &actions, nullptr, argv.data(), environ);
  posix_spawn_file_actions_destroy(&actions); close(fds[1]);
  if (failed) { close(fds[0]); return false; }
  out->clear(); char buf[65536];
  for (;;) { ssize_t got = read(fds[0], buf, sizeof buf); if (got < 0 && errno == EINTR) continue; if (got <= 0) break; out->append(buf, (size_t)got); }
  close(fds[0]); int status = 0; while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static void vr_scan_decls(const std::string &text, std::vector<coax_t_VRM_DeclSpan> *decls, std::vector<uint8_t> *norm) {
  for (size_t dc = 64, bc = std::max<size_t>(text.size() + 64, 256);; dc *= 2, bc *= 2) {
    decls->resize(dc); norm->resize(bc);
    const int64_t n = VRM_top_level_decls(vr_cstr(text), {decls->data(), (int64_t)dc}, {norm->data(), (int64_t)bc});
    if (n >= 0) { decls->resize((size_t)n); return; }
  }
}

static bool changed_procedures(const File *file, const std::string &ref, bool root_only, std::set<const ProcDecl *> *changed) {
  struct UnitDiff {
    bool read = false, absent = false;
    std::string ref_text;
    std::vector<coax_t_VRM_DeclSpan> now_decls, then_decls;
    std::vector<uint8_t> now_norm, then_norm;
  };
  struct RepoRef { bool ok = false, missing = false; std::string resolved, err_repo; };
  std::map<const SourceUnit *, UnitDiff> units;
  std::map<std::string, RepoRef> repos;
  std::string entry_canonical = (!file->src->units.empty() && file->src->units[0]) ? file->src->units[0]->canonical
                                                                                    : std::filesystem::weakly_canonical(file->src->path).string();
  std::string entry_top;
  if (!entry_canonical.empty()) {
    if (git_output(std::filesystem::path(entry_canonical).parent_path().string(), {"rev-parse", "--show-toplevel"}, &entry_top))
      while (!entry_top.empty() && (entry_top.back() == '\n' || entry_top.back() == '\r')) entry_top.pop_back();
    else entry_top.clear();
  }
  auto get_ref_text = [&](const std::string &canonical, std::string *text, bool *bad) -> bool {
    std::string dir = std::filesystem::path(canonical).parent_path().string(), top;
    if (!git_output(dir, {"rev-parse", "--show-toplevel"}, &top)) return false;
    while (!top.empty() && (top.back() == '\n' || top.back() == '\r')) top.pop_back();
    auto known = repos.find(top);
    if (known == repos.end()) {
      RepoRef rr{false, false, {}, top}; std::string ignored;
      const bool is_sub = !entry_top.empty() && top.size() > entry_top.size() + 1 && top.compare(0, entry_top.size(), entry_top) == 0 && top[entry_top.size()] == '/';
      if (is_sub) {
        if (!git_output(entry_top, {"rev-parse", "--verify", "--quiet", ref + "^{commit}"}, &ignored)) rr.err_repo = entry_top;
        else {
          std::string sub_rel = top.substr(entry_top.size() + 1), sub_sha;
          if (!git_output(entry_top, {"rev-parse", "--verify", "--quiet", ref + ":" + sub_rel}, &sub_sha)) { rr.ok = rr.missing = true; }
          else {
            while (!sub_sha.empty() && (sub_sha.back() == '\n' || sub_sha.back() == '\r')) sub_sha.pop_back();
            if (git_output(top, {"rev-parse", "--verify", "--quiet", sub_sha + "^{commit}"}, &ignored)) { rr.ok = true; rr.resolved = sub_sha; }
          }
        }
      } else if (git_output(top, {"rev-parse", "--verify", "--quiet", ref + "^{commit}"}, &ignored)) { rr.ok = true; rr.resolved = ref; }
      known = repos.emplace(top, rr).first;
    }
    if (!known->second.ok) { fprintf(stderr, "coax: --changed %s: no such commit in %s\n", ref.c_str(), known->second.err_repo.c_str()); *bad = true; return false; }
    if (known->second.missing) return false;
    const std::string rel = canonical.size() > top.size() + 1 && canonical.compare(0, top.size(), top) == 0 ? canonical.substr(top.size() + 1) : tree_path(canonical);
    return git_output(top, {"show", known->second.resolved + ":" + rel}, text);
  };
  std::map<size_t, bool> descriptor_same;
  for (const ProcDecl *p : file->procs) {
    if (root_only && !p->root_source) continue;
    size_t region = file->src->generated.size();
    for (size_t g = 0; g < file->src->generated.size(); g++)
      if (p->loc.offset >= file->src->generated[g].start && p->loc.offset < file->src->generated[g].end) { region = g; break; }
    const bool generated = region < file->src->generated.size();
    const SourceUnit *u = source_unit_at(file->src, generated ? file->src->generated[region].directive : p->loc);
    if (!u) { changed->insert(p); continue; }
    UnitDiff &d = units[u];
    if (!d.read) {
      d.read = true;
      vr_scan_decls(u->text, &d.now_decls, &d.now_norm);
      bool bad = false;
      if (!get_ref_text(u->canonical, &d.ref_text, &bad)) { if (bad) return false; d.absent = true; }
      else vr_scan_decls(d.ref_text, &d.then_decls, &d.then_norm);
    }
    if (d.absent) { changed->insert(p); continue; }
    if (generated) {
      const int64_t doff = source_point(file->src, file->src->generated[region].directive).loc.offset;
      std::vector<uint8_t> dbuf(u->text.size() + 16), rbuf(d.ref_text.size() + 16);
      const coax_string dir = VRM_import_directive_text(vr_cstr(u->text), doff, {dbuf.data(), (int64_t)dbuf.size()});
      if (!dir.count || !VRM_has_import_directive(vr_cstr(d.ref_text), dir, {rbuf.data(), (int64_t)rbuf.size()}) || region >= file->src->descriptor_inputs.size()) {
        changed->insert(p); continue;
      }
      auto same = descriptor_same.find(region);
      if (same == descriptor_same.end()) {
        const std::string &path = file->src->descriptor_inputs[region];
        std::string then, now; bool bad = false;
        const bool in_ref = get_ref_text(std::filesystem::weakly_canonical(path).string(), &then, &bad);
        if (bad) return false;
        const bool rd = read_record(path, &now);
        same = descriptor_same.emplace(region, in_ref && rd && then == now).first;
      }
      if (!same->second) changed->insert(p);
      continue;
    }
    const int64_t at = source_point(file->src, p->loc).loc.offset;
    if (VRM_proc_decl_changed({d.now_decls.data(), (int64_t)d.now_decls.size()}, {d.then_decls.data(), (int64_t)d.then_decls.size()}, at))
      changed->insert(p);
  }
  return true;
}

static void write_killers(const std::string &path, const std::string &text) {
  std::string temp = path + "." + std::to_string((long long)getpid());
  if (!native_write(temp, text) || rename(temp.c_str(), path.c_str()) != 0) remove(temp.c_str());
}

enum : uint32_t { NM_NOT_RUN = 0, NM_SURVIVED = 1, NM_SURVIVED_PART = 2, NM_TRAP = 3, NM_REFUSAL = 4, NM_CRASH = 5, NM_TICKS = 6, NM_WALL = 7 };
struct NativeMutants {
  bool ran = false, for_left_out = false;
  std::string why;
  std::vector<uint32_t> outcome;
  std::vector<int32_t> killer, rows;
  std::vector<uint8_t> judged, left_ran;
  size_t emitted = 0, checks = 0, runs = 0, first = 0;
  double emit = 0, compile = 0, baseline = 0, run = 0;
  std::chrono::steady_clock::time_point began;
};
static bool g_native_mutants_disagreed = false;

static bool native_compiler_found() {
  const char *cc = getenv("COAX_CC");
  const std::string compiler = cc && *cc ? cc : "cc";
  if (compiler.find('/') != std::string::npos) return access(compiler.c_str(), X_OK) == 0;
  const char *path = getenv("PATH");
  std::istringstream dirs(path && *path ? path : "/usr/bin:/bin");
  for (std::string dir; std::getline(dirs, dir, ':');)
    if (access(((dir.empty() ? "." : dir) + "/" + compiler).c_str(), X_OK) == 0) return true;
  return false;
}

template <class Start, class Line, class Ended>
static void native_mutant_pool(size_t tasks, uint64_t workers, double first_limit, Start start, Line line, Ended ended) {
  struct Process { pid_t pid = -1; int fd = -1; size_t task = 0; std::string buffer; std::chrono::steady_clock::time_point began; double limit = 0; };
  std::vector<Process> live; std::deque<size_t> again; size_t next = 0, held = 0;
  JobSlots slots(workers);
  auto finish = [&](size_t at, bool timed_out) {
    Process p = std::move(live[at]); live.erase(live.begin() + (std::ptrdiff_t)at);
    for (;;) { char chunk[65536]; const ssize_t got = read(p.fd, chunk, sizeof chunk); if (got < 0 && errno == EINTR) continue; if (got <= 0) break; p.buffer.append(chunk, (size_t)got); }
    for (size_t nl; (nl = p.buffer.find('\n')) != std::string::npos; p.buffer.erase(0, nl + 1)) line(p.task, p.buffer.substr(0, nl));
    close(p.fd); const int status = native_wait(p.pid);
    if (ended(p.task, status, timed_out)) again.push_back(p.task);
  };
  for (;;) {
    while ((next < tasks || !again.empty()) && live.size() < workers) {
      if (live.size() >= held) { if (!slots.start()) break; held++; }
      size_t task = !again.empty() ? (again.front()) : next++;
      if (!again.empty()) again.pop_front();
      const std::vector<std::string> args = start(task);
      int fds[2]; pid_t pid = -1;
      if (args.empty() || pipe(fds) != 0) { if (!args.empty()) ended(task, -1, false); continue; }
      fcntl(fds[0], F_SETFD, FD_CLOEXEC);
      if (native_spawn(args, fds[1], &pid) != 0) { close(fds[0]); close(fds[1]); ended(task, -1, false); continue; }
      close(fds[1]);
      live.push_back({pid, fds[0], task, {}, std::chrono::steady_clock::now(), first_limit});
    }
    if (next >= tasks && again.empty()) while (held > live.size()) { slots.stop(); held--; }
    if (live.empty()) { if (next >= tasks && again.empty()) break; continue; }
    std::vector<pollfd> polls;
    int wait_ms = (next < tasks || !again.empty()) && live.size() < workers ? 250 : -1;
    for (const Process &p : live) {
      polls.push_back(pollfd{p.fd, POLLIN, 0});
      const double left = p.limit - seconds_since(p.began);
      const int ms = left <= 0 ? 0 : left > 3600 ? 3600000 : (int)(left * 1000) + 1;
      if (wait_ms < 0 || ms < wait_ms) wait_ms = ms;
    }
    const int ready = poll(polls.data(), (nfds_t)polls.size(), wait_ms);
    if (ready < 0 && errno != EINTR) break;
    for (size_t at = live.size(); at-- > 0;) {
      Process &p = live[at];
      if (ready > 0 && polls[at].revents) {
        char chunk[65536]; const ssize_t got = read(p.fd, chunk, sizeof chunk);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) { finish(at, false); continue; }
        p.buffer.append(chunk, (size_t)got);
        for (size_t nl; (nl = p.buffer.find('\n')) != std::string::npos; p.buffer.erase(0, nl + 1)) {
          const double lim = line(p.task, p.buffer.substr(0, nl));
          if (lim >= 0) { p.began = std::chrono::steady_clock::now(); p.limit = lim; }
        }
        continue;
      }
      if (seconds_since(p.began) >= p.limit) { kill(p.pid, SIGKILL); finish(at, true); }
    }
  }
  for (const Process &p : live) { kill(p.pid, SIGKILL); close(p.fd); native_wait(p.pid); }
}
struct VrKeySet {
  std::vector<std::string> op_s, on_s, cp_s, cn_s;
  std::vector<coax_string> mkeys, ckeys;
  zvec<uint8_t> bytes;
};
static void vr_make_keys(const File *file, const std::vector<coax_t_VRM_Mutant> &vmuts, VrKeySet *ks) {
  const size_t mc = vmuts.size(), cc = (size_t)file->checks.count;
  ks->op_s.resize(mc); ks->on_s.resize(mc); ks->cp_s.resize(cc); ks->cn_s.resize(cc);
  std::vector<coax_string> ops(mc), ons(mc), cps(cc), cns(cc);
  size_t est = 64;
  for (size_t i = 0; i < mc; i++) {
    if (vmuts[i].owner_proc) {
      const auto *p = (const ProcDecl *)file_ag_object(file, vmuts[i].owner_proc);
      ks->op_s[i] = source_point(file->src, p->loc).path;
      ks->on_s[i] = to_std(p->name);
    }
    ops[i] = vr_cstr(ks->op_s[i]); ons[i] = vr_cstr(ks->on_s[i]);
    est += ks->op_s[i].size() + ks->on_s[i].size() + (size_t)vmuts[i].what.count + 32;
  }
  for (size_t c = 0; c < cc; c++) {
    ks->cp_s[c] = source_point(file->src, file->checks[(int32_t)c]->loc).path;
    ks->cn_s[c] = to_std(file->checks[(int32_t)c]->name);
    cps[c] = vr_cstr(ks->cp_s[c]); cns[c] = vr_cstr(ks->cn_s[c]);
    est += ks->cp_s[c].size() + ks->cn_s[c].size() + 8;
  }
  ks->mkeys.resize(mc); ks->ckeys.resize(cc);
  for (size_t bc = est;; bc *= 2) {
    ks->bytes.resize(bc);
    if (VRM_build_keys({vmuts.data(), (int64_t)mc}, {ops.data(), (int64_t)mc}, {ons.data(), (int64_t)mc},
                       {cps.data(), (int64_t)cc}, {cns.data(), (int64_t)cc},
                       {ks->mkeys.data(), (int64_t)mc}, {ks->ckeys.data(), (int64_t)cc}, {ks->bytes.data(), (int64_t)bc})) break;
  }
}

static void native_mutants(File *file, const std::vector<Mutant> &mutants, const std::vector<coax_t_VRM_Mutant> &vmuts,
                           const std::vector<size_t> &owned, const std::vector<uint64_t> &base,
                           const std::vector<std::vector<const ProcDecl *>> &paths, bool selective,
                           std::vector<int64_t> *hints, const std::vector<int64_t> &likely8, const std::vector<int64_t> &likely_counts,
                           const MutationOptions &opt, NativeMutants *native, const std::vector<uint8_t> &cannot) {
  const size_t total = mutants.size(), checks = (size_t)file->checks.count;
  bool left = false;
  for (uint8_t c : cannot) left = left || c;
  auto left_out = [&](int32_t c) { return (size_t)c < cannot.size() && cannot[(size_t)c]; };
  native->left_ran.assign(total, 0); native->outcome.assign(total, NM_NOT_RUN);
  native->killer.assign(total, -1); native->judged.assign(checks, 0); native->rows.assign(checks, -1);
  native->checks = checks; native->began = std::chrono::steady_clock::now();
  struct Said {
    NativeMutants *native; const std::vector<size_t> *owned;
    ~Said() {
      if (g_json_errors) return;
      if (!native->ran) {
        if (native->why.empty()) return;
        if (native->for_left_out) fprintf(stderr, "coax: mutate: native code cannot run the mutants (%s), so no check the evaluator cannot run decides a mutant\n", native->why.c_str());
        else fprintf(stderr, "coax: mutate --native: %s; the evaluator runs every mutant's checks, as without --native\n", native->why.c_str());
        return;
      }
      const char *trace = getenv("COAX_NATIVE_MUTANTS_TRACE");
      if (!trace || !*trace) return;
      size_t counts[8] = {}, judged = 0;
      for (size_t i : *owned) counts[native->outcome[i] < 8 ? native->outcome[i] : 0]++;
      for (uint8_t j : native->judged) judged += j;
      fprintf(stderr, "coax: native mutants: %zu of %zu mutants have a switch, %zu of %zu checks run natively; %zu killed"
              " (%zu trap, %zu refusal, %zu crash, %zu ticks, %zu wall), %zu survived, %zu survived what ran, %zu not run;"
              " %zu checks run, %zu mutants killed by the first; emit %.2f s, compile %.2f s, baseline %.2f s, mutants %.2f s\n",
              native->emitted, owned->size(), judged, native->checks, counts[3] + counts[4] + counts[5] + counts[6] + counts[7],
              counts[3], counts[4], counts[5], counts[6], counts[7], counts[1], counts[2], counts[0],
              native->runs, native->first, native->emit, native->compile, native->baseline, native->run);
    }
  } said{native, &owned};
  if (owned.empty()) return;
  if (!native_compiler_found()) { native->why = "no C compiler ($COAX_CC, else cc, is not on PATH)"; return; }
  NativeCheckCPlan plan;
  if (!native_plan(file, std::vector<bool>(checks, true), TEST_STEPS, &plan, &native->why)) { native->why = "the checks can't be emitted (" + native->why + ")"; return; }
  if (plan.checks.empty()) { native->why = "the checks can't be emitted (no check native code can hold)"; return; }
  for (size_t row = 0; row < plan.checks.size(); row++) native->rows[(size_t)plan.checks[row].declaration_index] = (int32_t)row;

  NativeMutantPlan sites;
  for (size_t i : owned) {
    const Mutant &mu = mutants[i];
    if (mu.site) sites.sites.push_back({(uint64_t)i + 1, mu.site_expr, mu.site_stmt, mu.site, mu.apply, mu.undo});
  }
  EmitOptions opts = g_native_opts;
  opts.wrapping = opts.library = opts.debug_info = opts.notes = opts.metal = opts.cuda = opts.metal_compute = false; opts.split = 0;
  auto t0 = std::chrono::steady_clock::now();
  const char *parts_env = getenv("COAX_NATIVE_CHECKS_PARTS");
  const size_t parts = parts_env && *parts_env ? (size_t)strtoull(parts_env, nullptr, 10) : (size_t)std::min<uint64_t>(available_cores(), 32);
  const std::vector<std::string> units = emit_check_binary_c(file, opts, plan, parts, &sites);
  native->emit = seconds_since(t0);
  std::vector<uint8_t> has_switch(total, 0);
  for (size_t k = 0; k < sites.sites.size(); k++) if (sites.emitted[k]) { has_switch[(size_t)sites.sites[k].id - 1] = 1; native->emitted++; }
  if (!native->emitted) { native->why = "no mutation site of this run is in code the check binary holds"; return; }

  const char *tmp = getenv("TMPDIR");
  std::string dir = std::string(tmp && *tmp ? tmp : "/tmp") + "/coax-native-mutants.XXXXXX";
  if (!mkdtemp(dir.data())) { native->why = "no temporary directory"; return; }
  struct Cleanup { std::string dir; ~Cleanup() { std::error_code ec; if (!getenv("COAX_NATIVE_MUTANTS_KEEP")) std::filesystem::remove_all(dir, ec); else fprintf(stderr, "coax: native mutants: kept in %s\n", dir.c_str()); } } cleanup{dir};
  t0 = std::chrono::steady_clock::now();
  std::string exe, compile_why;
  if (!native_compile(units, dir, &exe, &compile_why)) {
    native->why = compile_why.empty() ? "the C compiler failed on the mutant binary (a coax bug; COAX_NATIVE_MUTANTS_KEEP=1 keeps it)" : compile_why;
    return;
  }
  native->compile = seconds_since(t0);
  uint64_t jobs = opt.jobs ? opt.jobs : job_cap("COAX_MUTATE_JOBS", std::min<uint64_t>(available_cores(), 1024));
  if (uint64_t v = vr_env_count("COAX_NATIVE_MUTANTS_JOBS")) jobs = v;
  double check_seconds = 120;
  if (const char *s = getenv("COAX_CHECK_SECONDS")) { double v = strtod(s, nullptr); if (v > 0) check_seconds = v; }

  const size_t rows = plan.checks.size();
  std::vector<uint64_t> ticks(rows, 0); std::vector<double> seconds(rows, 0); std::vector<uint8_t> passed(rows, 0);
  {
    t0 = std::chrono::steady_clock::now();
    const size_t slices = (size_t)std::max<uint64_t>(1, std::min<uint64_t>(jobs, rows));
    struct Slice { size_t start; int64_t current = -1; std::chrono::steady_clock::time_point began; };
    std::vector<Slice> slice(slices); for (size_t w = 0; w < slices; w++) slice[w].start = w;
    native_mutant_pool(slices, slices, check_seconds,
      [&](size_t w) -> std::vector<std::string> { slice[w].current = -1; return slice[w].start >= rows ? std::vector<std::string>{} : std::vector<std::string>{exe, std::to_string(slice[w].start), std::to_string(slices)}; },
      [&](size_t w, const std::string &text) -> double {
        Slice &k = slice[w];
        const auto bl = VRM_nm_parse_base_line(vr_cstr(text));
        if (bl.kind == 1) { k.current = bl.row; k.began = std::chrono::steady_clock::now(); return check_seconds; }
        if (k.current < 0 || (size_t)k.current >= rows) return -1;
        if (bl.kind == 2) ticks[(size_t)k.current] = bl.ticks;
        else if (bl.kind == 3) { passed[(size_t)k.current] = 1; seconds[(size_t)k.current] = seconds_since(k.began); k.start = (size_t)k.current + slices; k.current = -1; }
        return -1;
      },
      [&](size_t w, int, bool) -> bool { Slice &k = slice[w]; if (k.current < 0) return false; k.start = (size_t)k.current + slices; return k.start < rows; });
    native->baseline = seconds_since(t0);
  }
  size_t judged = 0;
  for (size_t row = 0; row < rows; row++) if (passed[row]) { native->judged[(size_t)plan.checks[row].declaration_index] = 1; judged++; }
  if (!judged) { native->why = "no check passed as native code"; return; }

  std::vector<int64_t> cheap(checks); for (size_t i = 0; i < checks; i++) cheap[i] = (int64_t)i;
  std::stable_sort(cheap.begin(), cheap.end(), [&](int64_t a, int64_t b) { return base[(size_t)a] < base[(size_t)b]; });
  struct Schedule { std::string path; bool whole = true; std::vector<int64_t> order; };
  auto schedule_line = [&](int64_t c) { const size_t row = (size_t)native->rows[(size_t)c]; return std::to_string(row) + " " + std::to_string((unsigned long long)NM_tick_limit(ticks[row])) + "\n"; };
  std::map<const ProcDecl *, Schedule> schedules;
  bool left_judged = true;
  for (size_t c = 0; c < checks; c++) if (left_out((int32_t)c) && !native->judged[c]) left_judged = false;
  for (size_t i : owned) {
    if (!has_switch[i]) continue;
    const ProcDecl *owner = mutants[i].owner;
    if (schedules.count(owner)) continue;
    std::vector<uint8_t> enters(checks, 0);
    for (size_t c = 0; c < checks; c++) enters[c] = !owner || std::find(paths[c].begin(), paths[c].end(), owner) != paths[c].end();
    std::vector<int64_t> later(checks), ord(checks);
    const auto ns = VRM_nm_build_schedule((int64_t)checks, owner ? owner->ck_id : 0, selective, {cheap.data(), (int64_t)checks},
                                          {(const bool *)enters.data(), (int64_t)checks}, {(const bool *)cannot.data(), (int64_t)checks},
                                          {(const bool *)native->judged.data(), (int64_t)checks}, {later.data(), (int64_t)checks}, {ord.data(), (int64_t)checks});
    ord.resize((size_t)std::max<int64_t>(0, ns.count));
    Schedule s{dir + "/schedule" + std::to_string(schedules.size()), ns.whole, std::move(ord)};
    std::string text; for (int64_t c : s.order) text += schedule_line(c);
    if (!native_write(s.path, text)) { native->why = "can't write a schedule"; return; }
    schedules.emplace(owner, std::move(s));
  }
  std::vector<size_t> work;
  for (size_t i : owned) if (has_switch[i] && !schedules[mutants[i].owner].order.empty()) work.push_back(i);
  struct Run { int64_t current = -1; uint32_t stop = 0; bool survived = false; size_t began = 0; std::string own; };
  std::vector<Run> runs(work.size());
  const bool fixed_order = opt.trace || opt.source_order;
  std::map<const ProcDecl *, std::vector<int64_t>> found;
  auto row_seconds = [&](int64_t row) { return (double)NM_wall_ms((uint64_t)((row >= 0 && (size_t)row < rows ? seconds[(size_t)row] : 0) * 1000)) / 1000.0; };
  t0 = std::chrono::steady_clock::now();
  native_mutant_pool(work.size(), std::max<uint64_t>(1, std::min<uint64_t>(jobs, work.size())), check_seconds,
    [&](size_t t) -> std::vector<std::string> {
      const size_t i = work[t]; const Schedule &s = schedules[mutants[i].owner];
      std::string schedule = s.path;
      const int64_t hint = hints->empty() ? -1 : (*hints)[i];
      const coax_rv_s64 lk = !likely_counts.empty() ? coax_rv_s64{&likely8[i * 8], likely_counts[i]} : coax_rv_s64{nullptr, 0};
      auto &fc = found[mutants[i].owner]; if (fc.empty()) fc.assign(checks, 0);
      std::vector<uint8_t> usched(s.order.size()); int64_t ahead8[8];
      const int64_t an = VRM_nm_lead(fixed_order, hint, {s.order.data(), (int64_t)s.order.size()}, {(const bool *)cannot.data(), (int64_t)checks},
                                     lk, {fc.data(), (int64_t)checks}, {(bool *)usched.data(), (int64_t)usched.size()}, {ahead8, 8});
      if (an > 0) {
        std::string text;
        for (int64_t a = 0; a < an; a++) text += schedule_line(ahead8[a]);
        for (int64_t c : s.order) if (std::find(ahead8, ahead8 + an, c) == ahead8 + an) text += schedule_line(c);
        runs[t].own = dir + "/mutant" + std::to_string(i);
        if (native_write(runs[t].own, text)) schedule = runs[t].own; else runs[t].own.clear();
      }
      std::vector<std::string> args = {exe, "m", std::to_string(i + 1), schedule};
      if (hint >= 0 && (size_t)hint < checks && !left_out((int32_t)hint) && native->judged[(size_t)hint]) args.push_back(std::to_string(native->rows[(size_t)hint]));
      return args;
    },
    [&](size_t t, const std::string &text) -> double {
      Run &r = runs[t];
      const auto ml = VRM_nm_parse_mutant_line(vr_cstr(text));
      if (ml.kind == 1) { r.current = ml.row; r.began++; return row_seconds(r.current); }
      if (ml.kind == 2) r.stop = NM_TRAP;
      else if (ml.kind == 3) r.stop = NM_REFUSAL;
      else if (ml.kind == 4) r.stop = NM_TICKS;
      else if (ml.kind == 5) r.survived = true;
      return -1;
    },
    [&](size_t t, int status, bool timed_out) -> bool {
      Run &r = runs[t]; const size_t i = work[t]; const Schedule &s = schedules[mutants[i].owner];
      if (!r.own.empty()) remove(r.own.c_str());
      native->runs += r.began;
      if (r.survived && status >= 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0) { native->outcome[i] = s.whole ? NM_SURVIVED : NM_SURVIVED_PART; return false; }
      if (r.current < 0 || (size_t)r.current >= rows) return false;
      native->outcome[i] = timed_out ? NM_WALL : r.stop ? r.stop : NM_CRASH;
      native->killer[i] = (int32_t)plan.checks[(size_t)r.current].declaration_index;
      auto &fc = found[mutants[i].owner]; if (fc.empty()) fc.assign(checks, 0);
      fc[(size_t)native->killer[i]]++;
      if (r.began == 1) native->first++;
      return false;
    });
  native->run = seconds_since(t0); native->ran = true;
  for (size_t i : owned) {
    const bool through = native->outcome[i] == NM_SURVIVED || native->outcome[i] == NM_SURVIVED_PART;
    const bool by_left = VRM_nm_killed(native->outcome[i]) && native->killer[i] >= 0 && left_out(native->killer[i]);
    native->left_ran[i] = left && left_judged && has_switch[i] && (through || by_left);
    if (VRM_nm_killed(native->outcome[i])) { if (hints->empty()) hints->assign(total, -1); (*hints)[i] = native->killer[i]; }
  }
  if (const char *report = getenv("COAX_NATIVE_MUTANTS_REPORT")) if (*report) {
    VrKeySet ks; vr_make_keys(file, vmuts, &ks);
    std::string text;
    for (size_t i : owned) {
      const int32_t k = native->killer[i];
      std::string cname = k >= 0 ? to_std(file->checks[k]->name) : "";
      for (char &ch : cname) if (ch == '\t' || ch == '\n' || ch == '\r') ch = ' ';
      text += std::to_string(i) + "\t" + vr_str(VRM_nm_outcome_name(native->outcome[i])) + "\t" + cname + "\t" + vr_str(ks.mkeys[i]) + "\n";
    }
    if (!native_write(report, text)) fprintf(stderr, "coax: native mutants: cannot write '%s'\n", report);
  }
}
static void native_mutants_record(const std::string &path, const std::string &confirmed, const VrKeySet &ks,
                                  const std::vector<size_t> &owned, const NativeMutants &native) {
  std::string old; read_record(path, &old);
  std::vector<int64_t> own64(owned.begin(), owned.end()), kil64(native.killer.begin(), native.killer.end());
  std::vector<uint8_t> obuf(old.size() + confirmed.size() + ks.bytes.size() * 2 + 256);
  const coax_string merged = VRM_merge_native_killers(vr_cstr(old), vr_cstr(confirmed),
      {ks.mkeys.data(), (int64_t)ks.mkeys.size()}, {ks.ckeys.data(), (int64_t)ks.ckeys.size()},
      {own64.data(), (int64_t)own64.size()}, {native.outcome.data(), (int64_t)native.outcome.size()},
      {kil64.data(), (int64_t)kil64.size()}, {obuf.data(), (int64_t)obuf.size()});
  write_killers(path, vr_str(merged));
}

static void native_mutants_compare(const File *file, const std::vector<Mutant> &mutants, const std::vector<size_t> &owned,
                                   const std::vector<MutantResult> &results, NativeMutants &native, const MutationOptions &opt) {
  if (!native.ran) return;
  size_t agree = 0, limits = 0, disagree = 0, apart = 0;
  for (size_t i : owned) {
    const MutantResult &r = results[i];
    const uint32_t evaluator = r.killer < 0 ? 0 : r.stop == 2 ? 2 : 1;
    const bool same = r.killer >= 0 && r.killer == native.killer[i];
    const bool ran = r.killer >= 0 && (size_t)r.killer < native.judged.size() && native.judged[(size_t)r.killer];
    const uint32_t verdict = NM_compare(native.outcome[i], same, ran, evaluator);
    if (verdict == 0) agree++; else if (verdict == 1) limits++; else if (verdict == 3) apart++; else if (verdict == 2) disagree++;
    if (g_json_errors || (verdict != 2 && !(verdict == 1 && opt.stats))) continue;
    const Mutant &mu = mutants[i];
    const auto point = source_point(file->src, diagnostic_loc(file->src, mu.loc));
    const std::string ntxt = vr_str(VRM_nm_outcome_name(native.outcome[i])) + (native.killer[i] >= 0 ? " in '" + to_std(file->checks[native.killer[i]]->name) + "'" : "");
    const std::string etxt = r.killer < 0 ? "survived" : std::string(r.stop == 2 ? "stopped at its own limit in '" : "killed by '") + to_std(file->checks[r.killer]->name) + "'";
    fprintf(stderr, verdict == 2 ? "coax: native mutants disagree with the evaluator: mutant %zu (%s:%d:%d: %s): native code: %s; the evaluator: %s\n"
                                 : "native-mutant-limits %zu %s:%d:%d: %s: native code: %s; the evaluator: %s\n",
            i, point.path.c_str(), point.loc.line, point.loc.col, mu.what.c_str(), ntxt.c_str(), etxt.c_str());
  }
  if (disagree) g_native_mutants_disagreed = true;
  if (disagree && !g_json_errors)
    fprintf(stderr, "coax: native mutants: %zu disagreement%s with the evaluator: a coax bug in the native path. Every verdict in the report is the evaluator's.\n",
            disagree, disagree == 1 ? "" : "s");
  if (opt.stats && !g_json_errors)
    fprintf(stderr, "native-mutants agree=%zu limits=%zu disagree=%zu not-compared=%zu emit=%.2f compile=%.2f baseline=%.2f run=%.2f after-baseline=%.2f\n",
            agree, limits, disagree, apart, native.emit, native.compile, native.baseline, native.run, seconds_since(native.began));
}

struct MutationBaseline {
  std::vector<uint64_t> base;
  std::vector<std::vector<const ProcDecl *>> paths;
  coax_t_VRM_Facts facts{};
  double seconds = 0;
  uint64_t steps = 0;
  const std::set<const ProcDecl *> *changed = nullptr;
  std::vector<std::string> cannot;
};

static coax_t_VRM_DiscoverSummary vr_discover_unit(const File *file, const std::vector<coax_t_AG_Node> &nodes,
                                                   const std::string &unit, const std::set<const ProcDecl *> *changed, bool root_only,
                                                   std::vector<coax_t_VRM_Mutant> *out_vmuts, std::vector<int64_t> *out_unr, zvec<uint8_t> *tbytes) {
  const auto types = file_ag_types(file);
  std::vector<int64_t> pids, cids;
  std::vector<uint8_t> in_u, chg;
  for (const ProcDecl *p : file->procs) {
    pids.push_back(p->ck_id);
    in_u.push_back(unit.empty() || source_point(file->src, p->loc).path == unit);
    chg.push_back(changed ? changed->count(p) != 0 : 0);
  }
  for (const CheckDecl *c : file->checks) cids.push_back(c->ck_id);
  const size_t nn = nodes.size() + 1, tn = (size_t)types.count + 1;
  for (size_t mc = 128, uc = std::max<size_t>(pids.size() + 4, 16), bc = 16384;; mc *= 2, bc *= 2) {
    std::vector<uint8_t> rproc(nn), rtype(tn);
    out_vmuts->resize(mc); out_unr->resize(uc); tbytes->resize(bc);
    const auto s = VRM_discover({nodes.data(), (int64_t)nodes.size()}, types, {pids.data(), (int64_t)pids.size()}, {cids.data(), (int64_t)cids.size()},
                                {(const bool *)in_u.data(), (int64_t)in_u.size()}, changed != nullptr, {(const bool *)chg.data(), (int64_t)chg.size()},
                                root_only, {(bool *)rproc.data(), (int64_t)nn}, {(bool *)rtype.data(), (int64_t)tn},
                                {out_vmuts->data(), (int64_t)mc}, {out_unr->data(), (int64_t)uc}, {tbytes->data(), (int64_t)bc});
    if (s.capacity_exceeded) continue;
    out_vmuts->resize((size_t)s.mutant_count);
    out_unr->resize((size_t)s.unreached_count);
    return s;
  }
}
static int mutate_unit(Arena *arena, File *file, const MutationOptions &opt, const std::string &unit,
                       const MutationBaseline &baseline, std::string *killers) {
  const bool merging = !opt.merge.empty(), sharded = opt.shards != 0;
  const auto synced = vr_sync_nodes(file);
  std::vector<coax_t_VRM_Mutant> vmuts; std::vector<int64_t> unr_ids; zvec<uint8_t> dbytes;
  const auto disc = vr_discover_unit(file, synced, unit, baseline.changed, opt.root_only, &vmuts, &unr_ids, &dbytes);
  if (disc.invalid_spatial) { g_evidence.infrastructure = true; fprintf(stderr, "coax: incomplete or inconsistent spatial mutation metadata\n"); return 1; }
  if (disc.spatial_eligible || disc.spatial_no_alternative || disc.spatial_unsupported)
    fprintf(stderr, "spatial operators: %lld eligible token mutations, %lld no admitted alternate, %lld unsupported unary operations\n",
            (long long)disc.spatial_eligible, (long long)disc.spatial_no_alternative, (long long)disc.spatial_unsupported);
  const size_t total = vmuts.size();
  std::vector<Mutant> mutants; mutants.reserve(total);
  for (const auto &vm : vmuts) mutants.push_back(vr_bind_mutant(arena, file, vm));

  std::string fingerprint;
  if (merging || sharded) {
    std::vector<std::string> mpaths_s(total); std::vector<coax_string> mpaths(total); std::vector<coax_t_AG_Loc> mlocs(total);
    for (size_t i = 0; i < total; i++) {
      auto pt = source_point(file->src, diagnostic_loc(file->src, mutants[i].loc));
      mpaths_s[i] = std::move(pt.path); mpaths[i] = vr_cstr(mpaths_s[i]);
      mlocs[i] = {pt.loc.line, pt.loc.col, pt.loc.offset};
    }
    uint8_t fp16[16];
    fingerprint = vr_str(VRM_fingerprint(vr_cstr(COAX_RELEASE_VERSION), vr_cstr(file->execution_profile), vr_cstr(file->src->text),
        opt.root_only, vr_cstr(unit), vr_cstr(opt.changed), {vmuts.data(), (int64_t)total}, {mpaths.data(), (int64_t)total}, {mlocs.data(), (int64_t)total}, {fp16, 16}));
  }
  coax_t_VRM_Facts facts = baseline.facts;
  std::vector<MutantResult> results(total);
  std::vector<size_t> owned;
  NativeMutants native;
  bool left = false;
  VrKeySet ks;
  const bool need_keys = !opt.killers.empty();
  if (need_keys) vr_make_keys(file, vmuts, &ks);

  if (merging) {
    std::vector<std::string> rtexts_s(opt.merge.size());
    std::vector<coax_string> rpaths(opt.merge.size()), rtexts(opt.merge.size());
    for (size_t ri = 0; ri < opt.merge.size(); ri++) {
      if (!read_record(opt.merge[ri], &rtexts_s[ri])) { fprintf(stderr, "coax: cannot read shard record '%s'\n", opt.merge[ri].c_str()); g_evidence.infrastructure = true; return 1; }
      rpaths[ri] = vr_cstr(opt.merge[ri]); rtexts[ri] = vr_cstr(rtexts_s[ri]);
    }
    std::vector<uint8_t> seen_sh(65537, 0), ebuf(4096);
    std::vector<coax_t_VRM_Slot> mslots(total + 1);
    const auto mr = VRM_merge_shards({rpaths.data(), (int64_t)rpaths.size()}, {rtexts.data(), (int64_t)rtexts.size()}, vr_cstr(fingerprint),
                                     (int64_t)total, {(bool *)seen_sh.data(), (int64_t)seen_sh.size()}, {mslots.data(), (int64_t)mslots.size()}, {ebuf.data(), (int64_t)ebuf.size()});
    if (!mr.ok) { fwrite(mr.error_msg.data, 1, (size_t)mr.error_msg.count, stderr); g_evidence.infrastructure = true; return 1; }
    facts = mr.facts;
    for (size_t i = 0; i < total; i++) {
      results[i] = {(int32_t)mslots[i].killer, (int32_t)mslots[i].done, mslots[i].invocations, mslots[i].skipped, mslots[i].stop};
      owned.push_back(i);
    }
  } else {
    for (size_t i = 0; i < total; i++) if (!sharded || VRM_shard_owns(i, opt.shard, opt.shards)) owned.push_back(i);
    std::vector<int64_t> hints, likely8, likely_counts;
    if (need_keys) {
      hints.assign(total, -1); likely8.assign(total * 8 + 1, 0); likely_counts.assign(total + 1, 0);
      std::string ktext;
      if (read_record(opt.killers, &ktext) && !ktext.empty()) {
        const size_t rcap = (size_t)std::count(ktext.begin(), ktext.end(), '\n') + 8, ccap = (size_t)file->checks.count + 1;
        std::vector<coax_string> rkeys(rcap); std::vector<int64_t> rchecks(rcap), fscr(ccap);
        VRM_parse_killers(vr_cstr(ktext), {ks.mkeys.data(), (int64_t)total}, {ks.ckeys.data(), (int64_t)ks.ckeys.size()},
                          {rkeys.data(), (int64_t)rcap}, {rchecks.data(), (int64_t)rcap}, {fscr.data(), (int64_t)ccap},
                          {hints.data(), (int64_t)total}, {likely8.data(), (int64_t)likely8.size()}, {likely_counts.data(), (int64_t)likely_counts.size()});
      }
    }
    std::vector<uint8_t> cannot((size_t)file->checks.count, 0), by_left(total, 0);
    for (size_t c = 0; c < baseline.cannot.size() && c < cannot.size(); c++) cannot[c] = !baseline.cannot[c].empty();
    for (uint8_t c : cannot) left = left || c;
    native.for_left_out = !opt.native;
    if (opt.native || left)
      native_mutants(file, mutants, vmuts, owned, baseline.base, baseline.paths, facts.selective, &hints, likely8, likely_counts, opt, &native, cannot);
    std::vector<size_t> evaluated;
    for (size_t i : owned) {
      by_left[i] = left && native.ran && VRM_nm_killed(native.outcome[i]) && native.killer[i] >= 0 && cannot[(size_t)native.killer[i]];
      if (!by_left[i]) evaluated.push_back(i);
    }
    if (opt.native && native.ran && need_keys && !sharded) native_mutants_record(opt.killers, *killers, ks, owned, native);
    std::vector<int64_t> cheap;
    if (!opt.source_order && !opt.trace) {
      for (int32_t i = 0; i < file->checks.count; i++) cheap.push_back(i);
      std::stable_sort(cheap.begin(), cheap.end(), [&](int64_t a, int64_t b) { return baseline.base[(size_t)a] < baseline.base[(size_t)b]; });
    }
    MutationRun run{file, &mutants, &baseline.base, &baseline.paths, facts.selective, hints.empty() ? nullptr : &hints,
                    likely8.empty() || cheap.empty() ? nullptr : &likely8, likely_counts.empty() || cheap.empty() ? nullptr : &likely_counts,
                    cheap.empty() ? nullptr : &cheap, nullptr, nullptr, left ? &cannot : nullptr};
    const uint64_t jobs = opt.jobs ? opt.jobs : job_cap("COAX_MUTATE_JOBS", std::min<uint64_t>(available_cores(), 1024));
    const char *every_env = getenv("COAX_MUTATE_CHUNK_ALL");
    const bool every = every_env && *every_env && strcmp(every_env, "0") != 0;
    std::vector<uint8_t> chunked(total, 0);
    for (size_t i : owned) chunked[i] = MS_chunked(native.ran, native.ran ? native.outcome[i] : 0, every);
    const MutationWork work = plan_work(run, evaluated, chunked, jobs);
    const uint64_t workers = std::min<uint64_t>(jobs, work.items.size());
    if (!evaluate_work(run, evaluated, work, workers, &results)) { g_evidence.infrastructure = true; return 1; }
    for (size_t i : owned) {
      const bool ran = native.ran && native.left_ran[i];
      const uint32_t verdict = MS_verdict(results[i].killer >= 0, by_left[i], left, ran);
      if (by_left[i]) { results[i] = MutantResult{}; results[i].killer = native.killer[i]; results[i].done = 1; }
      else if (verdict == 2) results[i].killer = -2;
    }
    if (opt.stats && !work.chunked.empty())
      fprintf(stderr, "mutation-chunks %zu mutant%s in %zu chunk%s, at most %llu worker%s at once\n", work.chunked.size(),
              work.chunked.size() == 1 ? "" : "s", work.chunks.size(), work.chunks.size() == 1 ? "" : "s", (unsigned long long)workers, workers == 1 ? "" : "s");
    if (opt.native) native_mutants_compare(file, mutants, owned, results, native, opt);
  }
  if (opt.trace) for (size_t i : owned) fprintf(stderr, "mutation-outcome %zu %d\n", i, results[i].killer);
  std::vector<coax_t_VRM_Slot> rslots(total);
  for (size_t i = 0; i < total; i++) rslots[i] = {results[i].killer, results[i].invocations, results[i].skipped, results[i].stop, results[i].done};
  if (need_keys && !sharded) {
    std::vector<uint8_t> kbuf(ks.bytes.size() * 2 + 256);
    *killers += vr_str(VRM_format_killer_lines({ks.mkeys.data(), (int64_t)total}, {ks.ckeys.data(), (int64_t)ks.ckeys.size()}, {rslots.data(), (int64_t)total}, {kbuf.data(), (int64_t)kbuf.size()}));
  }
  uint64_t invocations = 0, skipped = 0;
  std::vector<const Mutant *> survivors, undecided;
  size_t equivalent = 0;
  for (size_t i : owned) {
    invocations += results[i].invocations; skipped += results[i].skipped;
    if (results[i].killer >= 0) continue;
    if (results[i].killer == -2) { undecided.push_back(&mutants[i]); continue; }
    if (VRM_marked_equivalent(vr_cstr(file->src->text), mutants[i].loc.offset)) equivalent++;
    else survivors.push_back(&mutants[i]);
  }
  std::string unreached;
  std::vector<const ProcDecl *> unreached_procs;
  for (int64_t pid : unr_ids) {
    const auto *p = (const ProcDecl *)file_ag_object(file, pid);
    unreached += (unreached.empty() ? "" : ", ") + to_std(p->name);
    unreached_procs.push_back(p);
  }
  FILE *report = sharded ? stderr : stdout;
  if (sharded) {
    uint8_t fbuf[256];
    const coax_string fln = VRM_facts_line(vr_cstr(fingerprint), (int64_t)total, opt.shards, facts, opt.root_only, {fbuf, sizeof fbuf});
    std::vector<int64_t> own64(owned.begin(), owned.end());
    std::vector<uint8_t> srec(owned.size() * 64 + 512);
    const coax_string srt = VRM_format_shard_record(opt.shard, opt.shards, fln, {own64.data(), (int64_t)own64.size()}, {rslots.data(), (int64_t)total}, {srec.data(), (int64_t)srec.size()});
    fwrite(srt.data, 1, (size_t)srt.count, stdout); fflush(stdout);
  }
  {
    std::vector<uint8_t> scbuf(unit.size() + opt.changed.size() + 512);
    const coax_string sct = VRR_format_mutate_scopes(opt.root_only, vr_cstr(unit), baseline.changed != nullptr, vr_cstr(opt.changed), disc.changed_procs, disc.scope_procs, {scbuf.data(), (int64_t)scbuf.size()});
    if (sct.count > 0) fwrite(sct.data, 1, (size_t)sct.count, report);
  }
  if (g_diagnostics_json) {
    for (const Mutant *mu : survivors)
      error_at(file->src, mu->loc, "E0414", "mutant survived: " + mu->what, "add a check that fails for this change, or end the line with '// mutant: equivalent' if it can't change behavior");
    for (const ProcDecl *p : unreached_procs)
      error_at(file->src, p->loc, "E0415", "'" + to_std(p->name) + "' is not reached by any check", "call it from a #test or #forall");
  } else {
    for (const Mutant *mu : survivors) {
      const auto point = source_point(file->src, diagnostic_loc(file->src, mu->loc));
      fprintf(report, "%s:%d:%d: mutant survived: %s\n", point.path.c_str(), point.loc.line, point.loc.col, mu->what.c_str());
      show_source(report, file->src, mu->loc);
    }
    if (!unreached.empty()) fprintf(report, "not reached by any check: %s\n", unreached.c_str());
  }
  for (size_t c = 0; c < baseline.cannot.size(); c++) {
    if (baseline.cannot[c].empty()) continue;
    const CheckDecl *check = file->checks[(int32_t)c];
    fprintf(report, "evaluator cannot run %s '%s' (%s): native code runs it for each mutant\n", check->forall ? "#forall" : "#test", to_std(check->name).c_str(), baseline.cannot[c].c_str());
  }
  if (!undecided.empty()) {
    const std::string why = !native.ran ? native.why : "a check the evaluator cannot run did not pass as native code with mutation switches, or the site is not in the native binary";
    for (const Mutant *mu : undecided) {
      const auto point = source_point(file->src, diagnostic_loc(file->src, mu->loc));
      fprintf(report, "%s:%d:%d: mutant not decided: %s\n", point.path.c_str(), point.loc.line, point.loc.col, mu->what.c_str());
    }
    fprintf(report, "%zu mutant%s not decided: %s passed every check the evaluator can run, and native code could not run the others (%s)\n",
            undecided.size(), undecided.size() == 1 ? "" : "s", undecided.size() == 1 ? "it" : "they", why.c_str());
  }
  {
    std::vector<uint8_t> cbuf(opt.changed.size() + 512);
    const coax_string cnt = VRR_format_mutate_counts(sharded, opt.shard, opt.shards, (int64_t)owned.size(), (int64_t)total,
        (int64_t)survivors.size(), (int64_t)equivalent, (int64_t)undecided.size(), baseline.changed != nullptr, vr_cstr(opt.changed), {cbuf.data(), (int64_t)cbuf.size()});
    fwrite(cnt.data, 1, (size_t)cnt.count, report); fflush(report);
  }
  const bool nothing_changed = baseline.changed && mutants.empty();
  g_evidence.mutation_outcome = EV_mutation(!mutants.empty() || nothing_changed, !survivors.empty(), !unreached.empty(), sharded);
  {
    std::vector<std::string> sv_paths; sv_paths.reserve(survivors.size());
    std::vector<coax_t_VRR_SurvivorJson> svj; svj.reserve(survivors.size());
    size_t jcap = unreached.size() + opt.changed.size() + 1024;
    for (const Mutant *mu : survivors) {
      auto pt = source_point(file->src, diagnostic_loc(file->src, mu->loc));
      jcap += pt.path.size() * 6 + mu->what.size() * 6 + 64;
      sv_paths.push_back(std::move(pt.path));
      svj.push_back({vr_cstr(sv_paths.back()), pt.loc.line, pt.loc.col, vr_cstr(mu->what)});
    }
    size_t cannot_count = 0;
    for (const std::string &c : baseline.cannot) cannot_count += !c.empty();
    std::vector<uint8_t> jbuf(jcap);
    g_evidence.mutation_detail = vr_str(VRR_format_mutation_detail_json((int64_t)total, (int64_t)owned.size(), {svj.data(), (int64_t)svj.size()},
        (int64_t)equivalent, (int64_t)undecided.size(), vr_cstr(unreached), opt.root_only, !unit.empty(), baseline.changed != nullptr,
        vr_cstr(opt.changed), disc.changed_procs, sharded, opt.shard, opt.shards, (int64_t)opt.merge.size(), facts.selective, left,
        (int64_t)cannot_count, {jbuf.data(), (int64_t)jbuf.size()}));
  }
  if (opt.stats) fprintf(stderr, "mutation-scheduling %s checks=%llu skipped=%llu borrowed=%d strings=%d unstable=%d\n",
                         facts.selective ? "selective" : "full", (unsigned long long)invocations, (unsigned long long)skipped, facts.borrowed, facts.strings, facts.unstable);
  return survivors.empty() && unreached.empty() && (!mutants.empty() || nothing_changed) ? 0 : 1;
}

static int mutate_command(Arena *arena, File *file, const MutationOptions &opt) {
  if (file->checks.count == 0) { fprintf(stderr, "coax: %s has no #test or #forall to mutate against\n", file->src->path.c_str()); return 1; }
  g_evidence.mutation = true;
  std::vector<std::string> units;
  for (const std::string &spelling : opt.units) {
    std::string unit; char *want = realpath(spelling.c_str(), nullptr);
    for (const auto &u : file->src->units) if (want && u->canonical == want) unit = u->path;
    free(want);
    if (unit.empty()) { fprintf(stderr, "coax: --unit %s is not a source unit of %s\n", spelling.c_str(), file->src->path.c_str()); return 1; }
    if (std::find(units.begin(), units.end(), unit) != units.end()) { fprintf(stderr, "coax: --unit %s names %s a second time\n", spelling.c_str(), unit.c_str()); return 1; }
    units.push_back(unit);
  }
  if (units.empty()) units.push_back("");
  const bool merging = !opt.merge.empty();
  MutationBaseline baseline;
  std::set<const ProcDecl *> changed;
  if (!opt.changed.empty()) {
    if (!changed_procedures(file, opt.changed, opt.root_only, &changed)) { g_evidence.infrastructure = true; return 1; }
    baseline.changed = &changed;
  }
  bool no_sites = false;
  if (baseline.changed && !merging) {
    const auto synced = vr_sync_nodes(file);
    no_sites = true;
    for (const std::string &u : units) {
      std::vector<coax_t_VRM_Mutant> vm; std::vector<int64_t> ur; zvec<uint8_t> tb;
      const auto ds = vr_discover_unit(file, synced, u, baseline.changed, opt.root_only, &vm, &ur, &tb);
      if (ds.mutant_count > 0 || ds.invalid_spatial) { no_sites = false; break; }
    }
  }
  if (no_sites) { baseline.base.assign((size_t)file->checks.count, 0); baseline.paths.assign((size_t)file->checks.count, {}); }
  bool unstable = false;
  if (!merging && !no_sites) {
    const auto began = std::chrono::steady_clock::now();
    const size_t count = (size_t)file->checks.count;
    std::vector<uint64_t> budgets(count, 0);
    const bool native_first = native_mode() != NativeMode::off && g_evidence.path.empty();
    if (native_first) {
      const uint64_t slot_limit = file->ct_memory->slot_limit;
      native_run(file, std::vector<bool>(count, true), TEST_STEPS);
      file->ct_memory->slot_limit = slot_limit; file->ct_memory->reset_peaks();
    }
    for (size_t i = 0; i < count; i++) budgets[i] = MS_baseline_budget(native_first && native_passed(file, i), file->checks[(int32_t)i]->steps, TEST_STEPS);
    if (!run_all_checks(file, TEST_STEPS, false, &baseline.base, nullptr, &baseline.paths, &unstable, nullptr, nullptr, false, nullptr, &budgets, native_first ? &baseline.cannot : nullptr)) {
      g_evidence.mutation_detail = "\"reason\":\"the checks fail before any mutation\"";
      fprintf(stderr, "coax: the checks fail before any mutation; make them pass first\n");
      return 1;
    }
    baseline.seconds = seconds_since(began);
    for (uint64_t s : baseline.base) baseline.steps += s;
    size_t cannot_count = 0; for (const std::string &c : baseline.cannot) cannot_count += !c.empty();
    if (opt.stats && cannot_count)
      fprintf(stderr, "mutation-baseline %zu check%s passed as native code and the evaluator cannot run %s; native code runs %s for each mutant\n",
              cannot_count, cannot_count == 1 ? "" : "s", cannot_count == 1 ? "it" : "them", cannot_count == 1 ? "it" : "them");
    size_t over = 0; uint64_t most = 0;
    for (size_t i = 0; i < count; i++) {
      const uint64_t own = file->checks[(int32_t)i]->steps ? file->checks[(int32_t)i]->steps : TEST_STEPS;
      if (baseline.base[i] > own) { over++; most = std::max(most, baseline.base[i]); }
    }
    if (opt.stats && over)
      fprintf(stderr, "mutation-baseline %zu check%s passed as native code and went over the evaluator's step budget (the most: %llu steps); a mutant gets ten times what its check used\n",
              over, over == 1 ? "" : "s", (unsigned long long)most);
    const auto synced = vr_sync_nodes(file);
    const auto types = file_ag_types(file);
    std::vector<int64_t> sids, pids, cids;
    for (const StructDecl *sd : file->structs) sids.push_back(sd->ck_id);
    for (const ProcDecl *p : file->procs) pids.push_back(p->ck_id);
    for (const CheckDecl *c : file->checks) cids.push_back(c->ck_id);
    std::vector<uint8_t> seen_t((size_t)types.count + 1, 0);
    baseline.facts.borrowed = VRM_borrowed_aggregate({synced.data(), (int64_t)synced.size()}, types, {sids.data(), (int64_t)sids.size()}, {(bool *)seen_t.data(), (int64_t)seen_t.size()});
    baseline.facts.strings = VRM_allocates_string({synced.data(), (int64_t)synced.size()}, types, {sids.data(), (int64_t)sids.size()}, {pids.data(), (int64_t)pids.size()}, {cids.data(), (int64_t)cids.size()});
    baseline.facts.unstable = unstable;
    baseline.facts.selective = MS_selective(opt.reference, baseline.facts.borrowed, baseline.facts.strings, baseline.facts.unstable);
    if (opt.stats) {
      uint8_t fbuf[256];
      const std::string why = vr_str(VRM_fallback_reasons(opt.reference, baseline.facts.borrowed, baseline.facts.strings, baseline.facts.unstable, {fbuf, sizeof fbuf}));
      fprintf(stderr, "mutation-baseline %.1f s, %llu steps over %d check%s; %s%s\n", baseline.seconds, (unsigned long long)baseline.steps,
              (int)file->checks.count, file->checks.count == 1 ? "" : "s",
              baseline.facts.selective ? "selective schedule: a mutant skips the checks that never enter its procedure" : "full schedule for every mutant: ", why.c_str());
    }
  }
  std::string killers; int status = 0;
  for (const std::string &unit : units) {
    if (mutate_unit(arena, file, opt, unit, baseline, &killers) != 0) status = 1;
    if (g_evidence.infrastructure) return 1;
  }
  if (!opt.killers.empty() && !opt.shards) write_killers(opt.killers, killers);
  if (g_native_mutants_disagreed && getenv("COAX_NATIVE_MUTANTS_STRICT")) return 3;
  return status;
}
}  // namespace coax
#include "sources.cpp"

#include <filesystem>
#include <cerrno>
#include <chrono>
#include <map>
#include <sstream>
#include <iomanip>
#include <set>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <pthread.h>
#include <thread>

extern char **environ;

namespace coax {

static const char *VERSION = COAX_RELEASE_VERSION;

int32_t g_error_count = 0;
bool g_json_errors = false;
bool g_diagnostics_json = false;
bool g_opt_notes = false;
static std::set<std::string> g_emitted_opt_notes;

void *arena_alloc(Arena *a, size_t size) {
  size = (size + 15) & ~(size_t)15;
  if (a->used + size > a->cap) {
    size_t cap = size > (1u << 20) ? size : (1u << 20);
    a->block = (uint8_t *)malloc(cap);  // the old block stays alive: nodes point into it
    if (!a->block) { fprintf(stderr, "coax: out of memory\n"); exit(2); }
    a->cap = cap;
    a->used = 0;
  }
  void *p = a->block + a->used;
  a->used += size;
  return p;
}

static coax_string ddg_sv(const std::string &s) { return {s.data(), (int64_t)s.size()}; }
static coax_string ddg_cstr(const char *s) { return {s ? s : "", s ? (int64_t)strlen(s) : 0}; }
template <class F> static std::string ddg_str(F &&fn, size_t init_cap = 256) {
  for (size_t cap = init_cap;; cap *= 2) {
    std::vector<uint8_t> buf(cap);
    const auto r = fn(coax_v_u8{buf.data(), (int64_t)cap});
    if (!r.overflow) return r.written > 0 ? std::string((const char *)buf.data(), (size_t)r.written) : std::string();
  }
}
static std::vector<coax_t_DDG_UnitSpan> ddg_units(const Source *src) {
  std::vector<coax_t_DDG_UnitSpan> out;
  if (!src) return out;
  out.reserve(src->units.size());
  for (const auto &u : src->units) out.push_back({ddg_sv(u->path), ddg_sv(u->text), u->begin, u->end, u->first_line});
  return out;
}
static std::vector<coax_t_DDG_GenRegion> ddg_regions(const Source *src) {
  std::vector<coax_t_DDG_GenRegion> out;
  if (!src) return out;
  out.reserve(src->generated.size());
  for (const auto &r : src->generated)
    out.push_back({r.start, r.end, {r.directive.line, r.directive.col, r.directive.offset}, ddg_sv(r.prefix)});
  return out;
}
static int64_t ddg_mode() { return g_diagnostics_json ? 2 : (g_json_errors ? 1 : 0); }

std::string json_string(const std::string &s) {
  return ddg_str([&](coax_v_u8 out) { return DDG_json_string(ddg_sv(s), out); }, s.size() + 16);
}

Loc diagnostic_loc(const Source *src, Loc loc) {
  if (!src || src->generated.empty()) return loc;
  const auto regs = ddg_regions(src);
  const auto m = DDG_diagnostic_loc({regs.data(), (int64_t)regs.size()}, {loc.line, loc.col, loc.offset});
  return {(int32_t)m.loc.line, (int32_t)m.loc.col, (int32_t)m.loc.offset};
}

struct PendingNote { const Source *src; Loc loc; bool has_loc; std::string message; };
static std::vector<PendingNote> g_pending_notes;

void diagnostic_note(const Source *src, Loc loc, bool has_loc, const std::string &message) {
  if (g_diagnostics_json) g_pending_notes.push_back({src, loc, has_loc, message});
}

static void diagnostic_json(const char *severity, const char *code, const std::string &message, const std::string &span,
                            const std::string &notes, const std::string &fixes) {
  fprintf(stderr, "{\"schema\":\"coax.diagnostic.v1\",\"severity\":\"%s\",\"code\":%s,\"message\":%s,\"span\":%s,\"notes\":[%s],\"fixes\":%s}\n",
          severity, json_string(code).c_str(), json_string(message).c_str(), span.c_str(), notes.c_str(), fixes.c_str());
}

static bool g_quiet_errors = false;  // a library's standalone check counts its errors and prints none

void emit_opt_note(const Source *src, Loc loc, const char *code, const char *pass,
                   const std::string &proc, const std::string &reason) {
  if (!g_opt_notes || g_quiet_errors) return;
  std::string path;
  int64_t line = loc.line > 0 ? loc.line : 1;
  if (src) {
    const auto units = ddg_units(src);
    const auto regs = ddg_regions(src);
    const auto pt = DDG_source_point(ddg_sv(src->path), {units.data(), (int64_t)units.size()},
                                     {regs.data(), (int64_t)regs.size()}, {loc.line, loc.col, loc.offset});
    path.assign(pt.path.data, (size_t)pt.path.count);
    if (pt.loc.line > 0) line = pt.loc.line;
  }
  const std::string dedup_key = path + "\n" + std::to_string(line) + "\n" + code + "\n" + pass + "\n" + proc + "\n" + reason;
  if (!g_emitted_opt_notes.insert(dedup_key).second) return;
  const std::string rendered = ddg_str([&](coax_v_u8 out) {
    return DDG_render_opt_note(g_json_errors, ddg_sv(path), line, ddg_cstr(code), ddg_cstr(pass), ddg_sv(proc), ddg_sv(reason), out);
  });
  fputs(rendered.c_str(), stderr);
}
struct CapacityUse {std::string code;uint64_t used=0,limit=0;CapacityDetail detail;};
static std::unique_ptr<CapacityRefusal> g_pending_capacity;
static std::set<std::string> g_refused;
static std::map<std::string,CapacityUse> g_capacity;
static uint32_t g_near_percent = 0;
uint32_t capacity_near_percent() {
  if (!g_near_percent) {
    uint32_t v = 75;
    if (const char *env = getenv("COAX_NEAR_LIMIT")) {
      const auto p = DDG_parse_near_percent(ddg_cstr(env));
      if (p.ok) v = p.percent;
      else fprintf(stderr, "coax: COAX_NEAR_LIMIT must be a whole percent from 1 to 100; using 75\n");
    }
    g_near_percent = v;
  }
  return g_near_percent;
}
bool capacity_near(uint64_t used, uint64_t limit) {
  return DDG_capacity_near(used, limit, capacity_near_percent());
}
void capacity_rank(std::vector<CapacityConsumer> *consumers) {
  if (consumers->empty()) return;
  std::vector<char> idx_backing(consumers->size() + 1, 'i');
  std::vector<coax_t_DDG_Consumer> items(consumers->size());
  for (size_t i = 0; i < consumers->size(); i++) {
    const auto &c = (*consumers)[i];
    items[i] = {ddg_sv(c.what), c.loc.offset, c.amount, {idx_backing.data(), (int64_t)i}, {"", 0}, {"", 0}};
  }
  const int64_t kept = DDG_capacity_rank({items.data(), (int64_t)items.size()});
  std::vector<CapacityConsumer> ranked;
  ranked.reserve((size_t)kept);
  for (int64_t k = 0; k < kept; k++) ranked.push_back(std::move((*consumers)[(size_t)items[(size_t)k].at.count]));
  *consumers = std::move(ranked);
}
static std::vector<coax_t_DDG_Consumer> ddg_consumers(const CapacityDetail &d) {
  std::vector<coax_t_DDG_Consumer> out;
  out.reserve(d.consumers.size());
  for (const auto &c : d.consumers)
    out.push_back({ddg_sv(c.what), c.loc.offset, c.amount, ddg_sv(c.at), ddg_sv(c.span_json), ddg_sv(c.place_json)});
  return out;
}
static void freeze_detail(CapacityDetail *d) {
  const auto units = ddg_units(d->src);
  const auto regs = ddg_regions(d->src);
  for (CapacityConsumer &c : d->consumers) {
    if (!c.has_loc || !d->src) {
      c.span_json = "null";
      c.place_json = ddg_str([&](coax_v_u8 out) { return DDG_place_json(false, {}, out); });
      continue;
    }
    const coax_t_DDG_Loc cloc{c.loc.line, c.loc.col, c.loc.offset};
    const auto pt = DDG_source_point(ddg_sv(d->src->path), {units.data(), (int64_t)units.size()}, {regs.data(), (int64_t)regs.size()}, cloc);
    const auto sp = DDG_file_span(ddg_sv(d->src->path), ddg_sv(d->src->text), ddg_sv(d->src->original_text),
                                  {units.data(), (int64_t)units.size()}, {regs.data(), (int64_t)regs.size()}, cloc);
    c.at = ddg_str([&](coax_v_u8 out) { return DDG_point_at_text(pt, out); });
    c.span_json = ddg_str([&](coax_v_u8 out) { return DDG_span_json(sp, out); });
    c.place_json = ddg_str([&](coax_v_u8 out) { return DDG_place_json(true, pt, out); });
  }
  d->src = nullptr;
}
void capacity_use(const char *name, const char *code, uint64_t used, uint64_t limit, CapacityDetail detail) {
  if (!limit) return;
  freeze_detail(&detail);
  auto &c = g_capacity[name];
  if (DDG_capacity_more_urgent(used, limit, c.used, c.limit)) c = {code, used, limit, std::move(detail)};
}
void capacity_use(const char *name, const char *code, uint64_t used, uint64_t limit) { capacity_use(name, code, used, limit, CapacityDetail{}); }
// Whole-program verdicts keep frozen capacity facts, not rendered stderr.
// The source key is exact; the same facts render in text or rich JSON.
static std::string authority_capacity_record() {
  std::ostringstream out;
  out << "coax.authority-check.v2\n" << g_capacity.size() << '\n';
  for (const auto &[name, c] : g_capacity) {
    out << std::quoted(name) << ' ' << std::quoted(c.code) << ' ' << c.used << ' ' << c.limit << ' '
        << std::quoted(c.detail.unit) << ' ' << std::quoted(c.detail.fix) << ' ' << c.detail.consumers.size() << '\n';
    for (const auto &v : c.detail.consumers)
      out << std::quoted(v.what) << ' ' << v.amount << ' ' << std::quoted(v.at) << ' '
          << std::quoted(v.span_json) << ' ' << std::quoted(v.place_json) << '\n';
  }
  return out.str();
}
static bool authority_restore_capacity(const std::string &record) {
  static const std::string schema = "coax.authority-check.v2\n";
  if (record.size() > 8 * 1024 * 1024 || record.compare(0, schema.size(), schema) != 0) return false;
  std::istringstream in(record.substr(schema.size()));
  size_t count = 0;
  if (!(in >> count) || count > 32) return false;
  std::map<std::string, CapacityUse> saved;
  for (size_t i = 0; i < count; ++i) {
    std::string name;
    CapacityUse c;
    size_t consumers = 0;
    if (!(in >> std::quoted(name) >> std::quoted(c.code) >> c.used >> c.limit >> std::quoted(c.detail.unit)
             >> std::quoted(c.detail.fix) >> consumers) || name.empty() || !c.limit ||
        consumers > CAPACITY_TOP || saved.count(name)) return false;
    for (size_t k = 0; k < consumers; ++k) {
      CapacityConsumer v;
      if (!(in >> std::quoted(v.what) >> v.amount >> std::quoted(v.at) >> std::quoted(v.span_json) >> std::quoted(v.place_json))) return false;
      c.detail.consumers.push_back(std::move(v));
    }
    saved.emplace(std::move(name), std::move(c));
  }
  in >> std::ws;
  if (!in.eof()) return false;
  // Publish only a complete record. These details are already frozen: do not
  // call freeze_detail again, which would replace their JSON spans with null.
  for (auto &[name, c] : saved) {
    auto &now = g_capacity[name];
    if (DDG_capacity_more_urgent(c.used, c.limit, now.used, now.limit)) now = std::move(c);
  }
  return true;
}
static void capacity_notes() {
  if (g_quiet_errors || (g_json_errors && !g_diagnostics_json)) return;
  const uint32_t near_pct = capacity_near_percent();
  for (const auto &[name, c] : g_capacity) {
    if (!DDG_capacity_near(c.used, c.limit, near_pct)) continue;
    const auto cons = ddg_consumers(c.detail);
    const coax_t_DDG_Capacity cap{true, g_refused.count(name) != 0, ddg_sv(name), ddg_sv(c.code),
                                  ddg_sv(c.detail.unit), ddg_sv(c.detail.fix), c.used, c.limit, near_pct};
    const std::string note = ddg_str([&](coax_v_u8 out) {
      return DDG_render_capacity_note(ddg_mode(), cap, {cons.data(), (int64_t)cons.size()}, out);
    });
    fputs(note.c_str(), stderr);
  }
}

void capacity_refusal(const CapacityRefusal &refusal) {
  g_pending_capacity = std::make_unique<CapacityRefusal>(refusal);
  g_refused.insert(refusal.resource);
  freeze_detail(&g_pending_capacity->detail);
}
void error_at(const Source *src, Loc loc, const char *code, const std::string &message, const std::string &given_fix) {
  g_error_count++;
  std::unique_ptr<CapacityRefusal> capacity = std::move(g_pending_capacity);
  if (g_quiet_errors) { g_pending_notes.clear(); return; }
  const auto units = ddg_units(src);
  const auto regs = ddg_regions(src);
  const coax_string spath = src ? ddg_sv(src->path) : coax_string{"", 0};
  const coax_string ftext = src ? ddg_sv(src->text) : coax_string{"", 0};
  const coax_string otext = src ? ddg_sv(src->original_text) : coax_string{"", 0};
  const auto prep = DDG_prepare_error(spath, ftext, otext, {units.data(), (int64_t)units.size()},
                                      {regs.data(), (int64_t)regs.size()}, {loc.line, loc.col, loc.offset}, capacity != nullptr);
  IdiomRepair cpp_rep;
  coax_t_DDG_Repair rep{};
  if (prep.try_idiom_repair &&
      idiom_repair(std::string(prep.span.text.data ? prep.span.text.data : "", (size_t)prep.span.text.count),
                   (size_t)prep.span.offset, code, message, &cpp_rep)) {
    rep = {true, cpp_rep.recode, ddg_sv(cpp_rep.message), ddg_sv(cpp_rep.fix)};
  }
  std::vector<coax_t_DDG_Note> notes;
  std::vector<std::vector<coax_t_DDG_UnitSpan>> note_units;
  std::vector<std::vector<coax_t_DDG_GenRegion>> note_regs;
  if (g_diagnostics_json) {
    note_units.reserve(g_pending_notes.size());
    note_regs.reserve(g_pending_notes.size());
    for (const PendingNote &pn : g_pending_notes) {
      coax_t_DDG_FileSpan nsp{};
      if (pn.has_loc && pn.src) {
        note_units.push_back(ddg_units(pn.src));
        note_regs.push_back(ddg_regions(pn.src));
        const auto &nu = note_units.back();
        const auto &nr = note_regs.back();
        nsp = DDG_file_span(ddg_sv(pn.src->path), ddg_sv(pn.src->text), ddg_sv(pn.src->original_text),
                            {nu.data(), (int64_t)nu.size()}, {nr.data(), (int64_t)nr.size()},
                            {pn.loc.line, pn.loc.col, pn.loc.offset});
      }
        notes.push_back({ddg_sv(pn.message), pn.has_loc && pn.src != nullptr, nsp});
      }
    }
    coax_t_DDG_Capacity cap{};
    std::vector<coax_t_DDG_Consumer> cons;
    if (capacity) {
      cons = ddg_consumers(capacity->detail);
      cap = {true, false, ddg_sv(capacity->resource), {"", 0}, ddg_sv(capacity->detail.unit),
             ddg_sv(capacity->detail.fix), capacity->used, capacity->limit, capacity_near_percent()};
    }
    const std::string rendered = ddg_str([&](coax_v_u8 out) {
      return DDG_render_error(ddg_mode(), prep, ftext, otext, {units.data(), (int64_t)units.size()},
                              {regs.data(), (int64_t)regs.size()}, ddg_cstr(code), ddg_sv(message), ddg_sv(given_fix),
                              rep, cap, {cons.data(), (int64_t)cons.size()}, {notes.data(), (int64_t)notes.size()}, out);
    }, 512);
    if (g_diagnostics_json) g_pending_notes.clear();
    fputs(rendered.c_str(), stderr);
}

void error_after(const Source *src, Loc loc, const char *code, const std::string &message, const std::string &fix,
                 const Source *cause_src, Loc cause) {
  const auto cu = ddg_units(cause_src);
  const auto cr = ddg_regions(cause_src);
  const auto cpt = DDG_source_point(cause_src ? ddg_sv(cause_src->path) : coax_string{"", 0},
                                    {cu.data(), (int64_t)cu.size()}, {cr.data(), (int64_t)cr.size()},
                                    {cause.line, cause.col, cause.offset});
  const std::string note = ddg_str([&](coax_v_u8 out) { return DDG_after_note(cpt, out); });
  diagnostic_note(cause_src, cause, true, note);
  error_at(src, loc, code, message, fix);
  if (!g_quiet_errors && !g_json_errors) fprintf(stderr, "  note: %s\n", note.c_str());
}

bool error_limit() {
  static bool said = false;
  if (g_error_count < PS_report_limit()) return false;
  if (!said && !g_quiet_errors) {
    const std::string line = ddg_str([&](coax_v_u8 out) { return DDG_render_error_limit(ddg_mode(), g_error_count, out); });
    if (!line.empty()) fputs(line.c_str(), stderr);
  }
  said = true;
  return true;
}

void show_source(FILE *out, const Source *src, Loc loc) {
  if (!src) return;
  const auto units = ddg_units(src);
  const auto regs = ddg_regions(src);
  const std::string s = ddg_str([&](coax_v_u8 buf) {
    return DDG_show_source(ddg_sv(src->text), ddg_sv(src->original_text),
                           {units.data(), (int64_t)units.size()}, {regs.data(), (int64_t)regs.size()},
                           {loc.line, loc.col, loc.offset}, buf);
  });
  if (!s.empty()) fputs(s.c_str(), out);
}


static bool write_file(const std::string &path, const std::string &data) {
  FILE *f = fopen(path.c_str(), "wb");
  if (!f) return false;
  bool ok = fwrite(data.data(), 1, data.size(), f) == data.size();
  return fclose(f) == 0 && ok;
}

// Runs argv[0] from PATH and returns its exit status (128+signal if killed).
static int run_process(const std::vector<std::string> &args,bool *started=nullptr) {
  if(started)*started=false;
  std::vector<char *> argv;
  for (const std::string &a : args) argv.push_back((char *)a.c_str());
  argv.push_back(nullptr);
  pid_t pid;
  int spawn_error = posix_spawnp(&pid, argv[0], nullptr, nullptr, argv.data(), environ);
  if (spawn_error != 0) {
    fprintf(stderr, "coax: cannot start '%s'\n", argv[0]);
    return 127;
  }
  if(started)*started=true;
  int status = 0;
  while (waitpid(pid, &status, 0) < 0) {if (errno != EINTR) return 1;}
  if (WIFEXITED(status)) return WEXITSTATUS(status);
  if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
  return 1;
}

static size_t g_library_cached = 0, g_library_checked = 0;  // library checks reused and run (ax-library-check-cache)
static size_t g_authority_cached = 0, g_authority_checked = 0;
uint64_t g_traversal_limit = 0;
static uint64_t g_check_slots = 0;  // --slots N on a compile: a smaller value-slot limit for its checks (0: the test limit)  // #authority check runs reused and run (ax-authority-check-cache)

// Observations of the checked Coax selection and host I/O. Hashing uses the
// existing Coax SHA-256 implementation, never a native fallback.
struct SemanticReport {
  std::string path,command,backend,emitted,artifact;
  coax_t_CP_Profile selection{};
  bool resolved=false,native_invoked=false,inputs_admitted=false;
  std::vector<std::pair<std::string,std::string>> sources,descriptors;
} g_semantic;
static bool profile_destination_disjoint(const std::string &path) {
  if(g_semantic.path.empty() || path.empty())return true;
  std::error_code first_error,second_error;
  auto report=std::filesystem::weakly_canonical(g_semantic.path,first_error);
  auto other=std::filesystem::weakly_canonical(path,second_error);
  bool same=!first_error && !second_error && report==other;
  std::error_code alias_error;
  same=same || std::filesystem::equivalent(g_semantic.path,path,alias_error);
  if(!same)return true;
  fprintf(stderr,"coax: profile report '%s' aliases an input or output '%s'\n",g_semantic.path.c_str(),path.c_str());
  g_semantic.resolved=false;g_timings.path.clear();return false;
}
static std::string profile_file_hash(const std::string &path) {
  std::string bytes;
  if(!read_record(path,&bytes))return "";
  return debug_source_hash(bytes);
}
static int finish_semantic_report(int status) {
  if(g_semantic.path.empty() || !g_semantic.resolved || !g_semantic.inputs_admitted)return status;
  const auto &p=g_semantic.selection;
  auto nullable=[](const std::string &s){return s.empty()?std::string("null"):json_string(s);};
  auto inputs=[](const auto &rows){
    std::string out="[";bool first=true;
    for(const auto &[path,hash]:rows){out+=(first?"":",")+std::string("{\"path\":")+json_string(path)+",\"sha256\":"+json_string(hash)+"}";first=false;}
    return out+"]";
  };
  if(!p.native && status==0)g_semantic.artifact=g_semantic.emitted;
  std::string text="{\"schema_version\":1,\"compiler\":"+json_string(VERSION)+",\"command\":"+json_string(g_semantic.command)+
    ",\"backend\":"+json_string(g_semantic.backend)+",\"profile_identity\":"+std::to_string(p.identity)+
    ",\"runtime_arithmetic\":"+json_string(p.arithmetic==1?"wrapping":"checked")+",\"interpreter_arithmetic\":\"checked\",\"build_profile\":"+
    json_string(p.development?"development":"release")+",\"selected_optimization_level\":"+std::to_string(p.optimization)+
    ",\"native_optimization_flag\":"+(g_semantic.native_invoked?json_string("-O"+std::to_string(p.optimization)):"null")+
    ",\"debug_info\":"+(p.debug_info?"true":"false")+",\"success\":"+(status==0?"true":"false")+",\"exit_status\":"+std::to_string(status)+
    ",\"sources\":"+inputs(g_semantic.sources)+",\"descriptors\":"+inputs(g_semantic.descriptors)+",\"emitted_sha256\":"+nullable(g_semantic.emitted)+
    ",\"artifact_sha256\":"+nullable(g_semantic.artifact)+"}\n";
  if(!write_file(g_semantic.path,text)){fprintf(stderr,"coax: cannot write profile report '%s'\n",g_semantic.path.c_str());return 1;}
  return status;
}
// The phases in pipeline order; a phase not named here follows them.
static const char *const TIMED_PHASES[]={"load","lex","imports","libraries","parse","check","evaluate","authority","emit","native_compile","link"};
static std::string timed_path(const std::string &path) {
  std::error_code ec;
  const auto rel=std::filesystem::path(path).lexically_relative(std::filesystem::current_path(ec));
  return ec || rel.empty() || *rel.begin()==".." ? path : rel.string();
}
static uint64_t ddg_sec_ns(double s) {
  if (s <= 0) return 0;
  const double ns = s * 1e9;
  if (ns >= (double)UINT64_MAX) return UINT64_MAX;
  const uint64_t r = (uint64_t)(ns + 0.5);
  return r == 0 ? 1 : r;
}
struct BuiltDeclCosts {
  std::vector<const DeclCost *> ptrs;
  std::vector<std::string> paths;
  std::vector<coax_t_DDG_DeclCost> rows;
};
static BuiltDeclCosts build_ddg_decl_costs() {
  BuiltDeclCosts out;
  const size_t n = g_decl_costs.by_decl.size();
  out.ptrs.reserve(n);
  out.paths.reserve(n);
  out.rows.reserve(n);
  for (const auto &[decl, cost] : g_decl_costs.by_decl) {
    out.ptrs.push_back(&cost);
    out.paths.push_back(timed_path(cost.path));
  }
  for (size_t i = 0; i < out.ptrs.size(); i++) {
    const DeclCost &c = *out.ptrs[i];
    out.rows.push_back({ddg_sv(c.kind), ddg_sv(c.name), ddg_sv(out.paths[i]), c.line,
                        ddg_sec_ns(c.eval_seconds), ddg_sec_ns(c.emit_seconds),
                        c.nodes, c.instances, c.instance_nodes, c.eval_steps, c.c_bytes});
  }
  return out;
}
static std::vector<const DeclCost *> top_declarations(bool by_work) {
  const auto built = build_ddg_decl_costs();
  std::vector<int64_t> order(std::min(built.rows.size(), g_decl_costs.top));
  const int64_t kept = DDG_rank_decl_costs({built.rows.data(), (int64_t)built.rows.size()}, by_work, g_decl_costs.top,
                                           {order.data(), (int64_t)order.size()});
  std::vector<const DeclCost *> out;
  out.reserve((size_t)kept);
  for (int64_t i = 0; i < kept; i++) out.push_back(built.ptrs[(size_t)order[(size_t)i]]);
  return out;
}
static void timings_table(double total) {
  std::vector<std::string> order(std::begin(TIMED_PHASES),std::end(TIMED_PHASES));
  for(const auto &[phase,duration]:g_timings.seconds)if(std::find(order.begin(),order.end(),phase)==order.end())order.push_back(phase);
  const double all=total>0?total:1;
  fprintf(stderr,"coax timings: %.3f s wall\n  %-26s %10s %7s\n",total,"phase","seconds","share");
  for(const std::string &phase:order){
    auto at=g_timings.seconds.find(phase);if(at==g_timings.seconds.end())continue;
    fprintf(stderr,"  %-26s %10.3f %6.1f%%\n",phase.c_str(),at->second,100*at->second/all);
    for(const auto &[part,duration]:g_timings.detail)
      if(part.size()>phase.size() && part.compare(0,phase.size()+1,phase+".")==0)fprintf(stderr,"    %-24s %10.3f %6.1f%%\n",part.c_str(),duration,100*duration/all);
  }
  auto slowest=[](auto rows,auto print){
    std::sort(rows.begin(),rows.end(),[](const auto &a,const auto &b){return a.seconds>b.seconds;});
    for(size_t i=0;i<rows.size() && i<10;i++)print(rows[i]);
    if(rows.size()>10)fprintf(stderr,"    ... %zu more\n",rows.size()-10);
  };
  if(!g_timings.checks.empty()){
    double sum=0;size_t reused=0;for(const auto &c:g_timings.checks){sum+=c.seconds;reused+=c.reused;}
    std::vector<TimedCheck> ran;for(const auto &c:g_timings.checks)if(!c.reused)ran.push_back(c);
    if(reused)fprintf(stderr,"  checks: %zu run, %.3f s, %zu reused (passed before with the same inputs); slowest:\n",ran.size(),sum,reused);
    else fprintf(stderr,"  checks: %zu run, %.3f s; slowest:\n",g_timings.checks.size(),sum);
    slowest(ran,[](const TimedCheck &c){fprintf(stderr,"    %9.3f s %12llu steps  %s %s%s (%s)\n",c.seconds,(unsigned long long)c.steps,c.kind.c_str(),c.name.c_str(),c.passed?"":" FAILED",c.phase.c_str());});
  }
  if(!g_capacity.empty()){
    fprintf(stderr,"  capacities: highest use of each limit\n");
    for(const auto &[name,c]:g_capacity)fprintf(stderr,"    %-34s %12llu of %-12llu %5.1f%%%s\n",name.c_str(),(unsigned long long)c.used,(unsigned long long)c.limit,100.0*(double)c.used/(double)c.limit,capacity_near(c.used,c.limit)?"  near the limit":"");
  }
  if(g_authority_cached)fprintf(stderr,"  authority: every check passed in an earlier compile of these sources; reused, none run\n");
  else if(!g_timings.parallel.empty())fprintf(stderr,"  authority checks: %s\n",g_timings.parallel.c_str());
  if(!g_timings.libraries.empty()){
    double ran=0,cached=0;size_t n_ran=0;
    for(const auto &l:g_timings.libraries){if(l.cached)cached+=l.seconds;else {ran+=l.seconds;n_ran++;}}
    fprintf(stderr,"  libraries: %zu checked alone (%.3f s), %zu cached (%.3f s); slowest:\n",n_ran,ran,g_timings.libraries.size()-n_ran,cached);
    slowest(g_timings.libraries,[](const TimedLibrary &l){fprintf(stderr,"    %9.3f s %-7s %s\n",l.seconds,l.cached?"cached":"checked",timed_path(l.path).c_str());});
  }
  if(!g_decl_costs.by_decl.empty()){
    const size_t keep=g_decl_costs.top;g_decl_costs.top=std::min<size_t>(keep,10);
    fprintf(stderr,"  declarations: %zu; slowest (evaluate + emit seconds, work = nodes + instance nodes + steps):\n",g_decl_costs.by_decl.size());
    for(const DeclCost *c:top_declarations(false))fprintf(stderr,"    %9.3f s %12llu work %4llu inst  %s %s (%s:%d)\n",c->seconds(),(unsigned long long)c->work(),(unsigned long long)c->instances,c->kind.c_str(),c->name.c_str(),timed_path(c->path).c_str(),c->line);
    fprintf(stderr,"  most work:\n");
    for(const DeclCost *c:top_declarations(true))fprintf(stderr,"    %9.3f s %12llu work %4llu inst  %s %s (%s:%d)\n",c->seconds(),(unsigned long long)c->work(),(unsigned long long)c->instances,c->kind.c_str(),c->name.c_str(),timed_path(c->path).c_str(),c->line);
    g_decl_costs.top=keep;
  }
}
static void check_cache_finish();  // the check cache's inline eviction, before the command answers
static int finish_profile(int status) {
  check_cache_finish();
  capacity_notes();
  status=finish_semantic_report(status);
  if(!g_timings.on()) return status;
  const double total=seconds_since(g_timings.start);
  if(g_timings.table)timings_table(total);
  if(g_timings.path.empty()) return status;
  std::vector<coax_t_DDG_TimedPhase> phases, details;
  for(const auto &[phase,duration]:g_timings.seconds) phases.push_back({ddg_sv(phase), ddg_sec_ns(duration)});
  for(const auto &[part,duration]:g_timings.detail) details.push_back({ddg_sv(part), ddg_sec_ns(duration)});
  std::vector<coax_t_DDG_TimedWork> works;
  for(const auto &[part,units]:g_timings.work) works.push_back({ddg_sv(part), units});
  std::vector<coax_t_DDG_TimedCheck> checks;
  for(const auto &c:g_timings.checks) checks.push_back({ddg_sv(c.kind), ddg_sv(c.name), ddg_sv(c.phase), ddg_sec_ns(c.seconds), c.steps, c.cases, c.passed, c.reused});
  const uint32_t near_pct = capacity_near_percent();
  std::vector<coax_t_DDG_TimedCap> caps;
  std::vector<coax_t_DDG_Consumer> all_cons;
  for(const auto &[name,c]:g_capacity) {
    const int64_t start = (int64_t)all_cons.size();
    const auto cons = ddg_consumers(c.detail);
    all_cons.insert(all_cons.end(), cons.begin(), cons.end());
    caps.push_back({ddg_sv(name), ddg_sv(c.code), ddg_sv(c.detail.unit), ddg_sv(c.detail.fix), c.used, c.limit,
                    DDG_capacity_near(c.used, c.limit, near_pct), near_pct, start, (int64_t)cons.size()});
  }
  const auto built_decls = build_ddg_decl_costs();
  const size_t ord_cap = std::min(built_decls.rows.size(), g_decl_costs.top);
  std::vector<int64_t> by_sec(ord_cap), by_work(ord_cap);
  const int64_t n_sec = DDG_rank_decl_costs({built_decls.rows.data(), (int64_t)built_decls.rows.size()}, false, g_decl_costs.top, {by_sec.data(), (int64_t)by_sec.size()});
  const int64_t n_work = DDG_rank_decl_costs({built_decls.rows.data(), (int64_t)built_decls.rows.size()}, true, g_decl_costs.top, {by_work.data(), (int64_t)by_work.size()});
  std::vector<std::string> lib_paths;
  lib_paths.reserve(g_timings.libraries.size());
  for(const auto &l:g_timings.libraries) lib_paths.push_back(timed_path(l.path));
  std::vector<coax_t_DDG_TimedLib> libs;
  libs.reserve(g_timings.libraries.size());
  for(size_t i = 0; i < g_timings.libraries.size(); i++) {
    const auto &l = g_timings.libraries[i];
    libs.push_back({ddg_sv(lib_paths[i]), ddg_sec_ns(l.seconds), l.cached, l.checks});
  }
  const coax_t_DDG_TimingsSummary sum{ddg_cstr(VERSION), status == 0, status, g_timings.generated_bytes, g_timings.instances,
                                      g_timings.instance_bytes, g_timings.run_steps, g_timings.evaluated_steps,
                                      g_timings.peak_slots, g_timings.peak_containers, g_timings.peak_string_bytes,
                                      g_timings.traversal_work, g_library_cached, g_library_checked,
                                      g_authority_cached, g_authority_checked, g_check_reuse.reused, g_check_reuse.ran,
                                      ddg_sv(g_timings.parallel), ddg_sec_ns(total),
                                      (uint64_t)g_decl_costs.by_decl.size(), (uint64_t)g_decl_costs.top};
  const std::string json = ddg_str([&](coax_v_u8 out) {
    return DDG_render_timings_json(sum, {phases.data(), (int64_t)phases.size()}, {details.data(), (int64_t)details.size()},
                                   {works.data(), (int64_t)works.size()}, {checks.data(), (int64_t)checks.size()},
                                   {caps.data(), (int64_t)caps.size()}, {all_cons.data(), (int64_t)all_cons.size()},
                                   {built_decls.rows.data(), (int64_t)built_decls.rows.size()},
                                   {by_sec.data(), n_sec}, {by_work.data(), n_work},
                                   {libs.data(), (int64_t)libs.size()}, out);
  }, 4096);
  if(!write_file(g_timings.path,json)) {fprintf(stderr,"coax: cannot write timing report '%s'\n",g_timings.path.c_str());return 1;}return status;
}

static std::string compiler_hash();
static std::string executable_path();
// The coax.evidence.v1 record (see Evidence in verify.cpp). Every claim is
// bound to the source units, compiler, evaluator target, profile, selection
// and budgets; the verdict is EV_verdict over the claims' outcomes, so a run
// that executed nothing, or stopped early, is never a pass.
static int write_evidence(const std::string &cmd, const std::string &input, const Source *src, const EmitOptions &opts, bool checked,
                          int status, uint64_t steps, uint64_t slots, const char *only, bool list, const MutationOptions &mutation) {
  if (g_evidence.path.empty()) return status;
  static const char *names[] = {"passed", "counterexample", "inconclusive", "infrastructure-error", "not-checked"};
  auto outcome = [](uint32_t o) { return json_string(names[o < 5 ? o : 3]); };
  uint32_t bits = 0;
  std::string claims;
  for (const EvidenceClaim &c : g_evidence.claims) {
    bits = EV_add(bits, c.outcome);
    std::string at = "null";
    if (c.loc.line) {
      auto p = source_point(src, c.loc);
      at = "{\"file\":" + json_string(p.path) + ",\"line\":" + std::to_string(p.loc.line) + ",\"col\":" + std::to_string(p.loc.col) + "}";
    }
    claims += std::string(claims.empty() ? "" : ",") + "{\"kind\":" + json_string(c.kind) + ",\"name\":" + json_string(c.name) +
              ",\"outcome\":" + outcome(c.outcome) + ",\"at\":" + at + ",\"cases\":" + std::to_string(c.cases) +
              ",\"steps\":" + std::to_string(c.steps) + (c.code.empty() ? "" : ",\"code\":" + json_string(c.code)) +
              (c.message.empty() ? "" : ",\"message\":" + json_string(c.message)) +
              (c.counterexample.empty() ? "" : ",\"counterexample\":" + json_string(c.counterexample)) + "}";
  }
  std::string mutation_row = "null";
  if (cmd == "mutate") {
    uint32_t m = g_evidence.infrastructure ? 3 : g_evidence.mutation && !g_evidence.mutation_detail.empty() && checked ? g_evidence.mutation_outcome : 4;
    if (g_evidence.mutation_detail.rfind("\"reason\"", 0) == 0) m = 4;
    bits = EV_add(bits, m);
    mutation_row = "{\"outcome\":" + outcome(m) + (g_evidence.mutation_detail.empty() ? "" : "," + g_evidence.mutation_detail) + "}";
  }
  if (g_evidence.infrastructure) bits = EV_add(bits, 3);
  if (!checked) bits = EV_add(bits, 4);
  std::string sources;
  for (const auto &unit : src->units)
    sources += std::string(sources.empty() ? "" : ",") + "{\"path\":" + json_string(unit->canonical) + ",\"sha256\":" + json_string(unit_text_sha(*unit)) + "}";
  // The client's binary, never /proc/self/exe: a request a resident forked
  // (serve.cpp) runs the resident's image, and when the file the resident
  // started from was replaced since (another checkout installing the same
  // bytes), /proc/self/exe names "PATH (deleted)" and nothing can be read
  // there, so the evidence named no compiler (#13335, #13336, #13342).
  // compiler_hash() is the resident's memo of these bytes, or the hash of the
  // client's path (executable_path()).
#ifndef COAX_BOOTSTRAP_IMPORTER
  const std::string compiler_hash_value = compiler_hash();
#else
  const std::string compiler_hash_value = profile_file_hash(executable_path());
#endif
  std::string text = "{\"schema\":\"coax.evidence.v1\",\"command\":" + json_string(cmd) + ",\"input\":" + json_string(input) +
      ",\"compiler\":{\"version\":" + json_string(VERSION) + ",\"sha256\":" + (compiler_hash_value.empty() ? "null" : json_string(compiler_hash_value)) + "}" +
      ",\"target\":{\"name\":\"coax-evaluator\",\"note\":\"checks run in the compile-time evaluator, not generated code\"}" +
      ",\"profile\":{\"arithmetic\":\"checked\",\"selected_runtime_arithmetic\":" + json_string(opts.wrapping ? "wrapping" : "checked") + ",\"library\":" + (opts.library ? "true" : "false") + "}" +
      ",\"selection\":{\"only\":" + (only ? json_string(only) : "null") + ",\"list\":" + (list ? "true" : "false") +
      ",\"root_only\":" + (mutation.root_only ? "true" : "false") + "}" +
      ",\"budgets\":{\"check_steps\":" + std::to_string(cmd == "mutate" ? TEST_STEPS : steps) + ",\"check_slots\":" + std::to_string(slots) +
      ",\"check_containers\":" + std::to_string(CB_test_container_limit()) + ",\"run_steps\":" + std::to_string(opts.run_steps) + "}" +
      ",\"sources\":[" + sources + "],\"front_end\":" + (checked ? "\"ok\"" : "\"failed\"") +
      ",\"claims\":[" + claims + "],\"mutation\":" + mutation_row + ",\"exit_status\":" + std::to_string(status) +
      ",\"verdict\":" + outcome(EV_verdict(bits)) + "}\n";
  if (!write_file(g_evidence.path, text)) {
    fprintf(stderr, "coax: cannot write evidence record '%s'\n", g_evidence.path.c_str());
    return 1;
  }
  return status;
}

// Descriptor parsing and code generation run inside the compiler.
// Generated declarations are appended after user text to preserve user locations.
static bool import_protos(Source *src, const EmitOptions &opts, std::vector<Token> &tokens, std::vector<std::pair<int, int>> *blanked_out = nullptr) {
  bool any_import_proto = false;
  for (const Token &t : tokens) {
    if (t.kind == Tok::directive && str_eq(t.text, "import_proto")) { any_import_proto = true; break; }
  }
  if (!any_import_proto) return true;
  struct Request { std::string path, prefix; Loc loc; int end; };
  std::vector<Request> requests;
  auto input=parser_tokens(tokens);
  const auto caps=PS_caps((int64_t)input.size(),(int64_t)src->text.size());
  zvec<coax_t_PS_Import> records((size_t)caps.imports);
  const auto scan=PS_imports({input.data(),(int64_t)input.size()},{records.data(),(int64_t)records.size()},opts.metal);
  if(scan.code.count) {
    error_at(src,parser_loc(scan.loc),std::string(scan.code.data,(size_t)scan.code.count).c_str(),
        std::string(scan.message.data,(size_t)scan.message.count));return false;
  }
  if(!scan.count) return true;
  for(int64_t i=0;i<scan.count;i++) {
    const auto &r=records[(size_t)i];requests.push_back({to_std(parser_str(r.path)),to_std(parser_str(r.prefix)),parser_loc(r.loc),(int)r.end});
  }
  src->original_text = src->text;
  std::string generated;
  std::unordered_map<std::string, PackageConfig> proto_pkgs;
  for (const auto &pc : src->packages) proto_pkgs[pc.name] = pc;
  for (const Request &r : requests) {
    std::filesystem::path path;
    if (!r.path.empty() && r.path[0] == '@') {
      std::string resolved, pkg_err;
      if (!resolve_package_path(proto_pkgs, r.path, &resolved, &pkg_err)) {
        error_at(src, r.loc, "E0502", pkg_err);
        return false;
      }
      path = std::filesystem::absolute(std::filesystem::path(resolved));
    } else {
      path = std::filesystem::path(r.path);
      if (path.is_relative()) path = std::filesystem::absolute(std::filesystem::path(source_point(src, r.loc).path).parent_path() / path);
    }
    src->descriptor_inputs.push_back(std::filesystem::absolute(path).lexically_normal().string());
    if(!profile_destination_disjoint(src->descriptor_inputs.back()))return false;
    std::string desc_raw;
    proto::Result result = proto::import_file(path.lexically_normal().string(), r.prefix, VERSION,!g_semantic.path.empty(),&desc_raw);
    if (!result.error.empty()) {
      error_at(src, r.loc, "E0502", result.error);
      return false;
    }
    { std::error_code ec; auto canon = std::filesystem::weakly_canonical(path, ec);
      serve_watch_file(ec ? path.lexically_normal().string() : canon.string(), desc_raw, false); }
    if(!g_semantic.path.empty())g_semantic.descriptors.emplace_back(src->descriptor_inputs.back(),result.descriptor_sha256);
    std::string &text = result.source;
    if (generated.size() + text.size() + 1 > 16 * 1024 * 1024) {
      error_at(src, r.loc, "E0502", "generated import exceeds source budget");
      return false;
    }
    src->import_provenance.push_back(result.provenance);
    int32_t start = (int32_t)(src->text.size() + generated.size() + 1);
    src->generated.push_back({start, start + (int32_t)text.size(), r.loc, r.prefix});
    generated += "\n" + text;
  }
  for (const Request &r : requests) {
    if (blanked_out) blanked_out->push_back({r.loc.offset, r.end});
    for (int i = r.loc.offset; i < r.end; i++) if (src->text[(size_t)i] != '\n') src->text[(size_t)i] = ' ';
  }
  src->text += generated;
  return true;
}

enum class Output : uint8_t { none, c, header, layout, deps, declarations, modules, lowering, effects, trust, stack, script, script_face, goals };

// `coax deps --declarations` (schema coax.declarations.v1): each unit's
// logical owner, every top-level declaration's nominal ID and every resolved
// reference between declarations, from the checked graph. IDs come from the
// checked tuple encoding (lib/compiler/sources.coax); null means the
// declaring unit has no #module owner, so no stable identity is claimed.
struct DeclarationReport {
  const Source *src;
  std::string text;
  bool first = true;
  std::string id_json(uint8_t kind, Str name, Loc loc) const {
    std::string id = declaration_id(src, kind, name, loc);
    return id.empty() ? "null" : json_string(id);
  }
  std::string unit_json(Loc loc) const {
    const SourceUnit *unit = source_unit_at(src, loc);
    return unit ? json_string(unit->canonical) : "null";
  }
  void reference(const std::string &from, uint8_t kind, Str name, Loc decl, Loc at) {
    static const char *KINDS[] = {"proc", "struct", "enum", "const"};
    text += std::string(first ? "" : ",") + "{\"from\":" + from + ",\"to\":" + id_json(kind, name, decl) +
            ",\"kind\":\"" + KINDS[kind] + "\",\"name\":" + json_string(to_std(name)) +
            ",\"unit\":" + unit_json(at) + ",\"line\":" + std::to_string(source_point(src, at).loc.line) + "}";
    first = false;
  }
  void type(const std::string &from, Type t, Loc at) {
    while (t && (t->kind == TypeKind::array || t->kind == TypeKind::view)) t = t->elem;
    if (!t) return;
    if (t->kind == TypeKind::struct_ && t->struct_decl) reference(from, 1, t->struct_decl->name, t->struct_decl->loc, at);
    if (t->kind == TypeKind::enum_ && t->enum_decl) reference(from, 2, t->enum_decl->name, t->enum_decl->loc, at);
  }
  void expr(const std::string &from, const Expr *e) {
    if (!e) return;
    if (e->kind == ExprKind::call && e->proc) reference(from, 0, e->proc->name, e->proc->loc, e->loc);
    if (e->kind == ExprKind::ident && e->constant) reference(from, 3, e->constant->name, e->constant->loc, e->loc);
    if (e->kind == ExprKind::struct_lit || e->kind == ExprKind::cast || e->kind == ExprKind::enum_value || e->kind == ExprKind::array_lit) type(from, e->type, e->loc);
    expr(from, e->lhs); expr(from, e->rhs); expr(from, e->third);
    for (const Expr *a : e->args) expr(from, a);
    for (const FieldInit &f : e->fields) expr(from, f.value);
  }
  void stmt(const std::string &from, const Stmt *s) {
    if (!s) return;
    if (s->kind == StmtKind::var || s->kind == StmtKind::for_range || s->kind == StmtKind::for_each) type(from, s->type, s->loc);
    expr(from, s->expr); expr(from, s->expr2); expr(from, s->target);
    for (const Stmt *b : s->body) stmt(from, b);
    stmt(from, s->then_); stmt(from, s->else_);
  }
};

// `coax deps --modules` (schema coax.modules.v1): conservative module-scoped
// revisions, separate from nominal IDs, physical source hashes and the
// selected profile. A module's content revision covers its member units; its
// revision adds what it depends on: other modules' revisions, the hashes of
// unowned units it loads (transitively) and, when a member imports a
// protobuf descriptor, every descriptor input. Canonical revision text and
// digest order are checked in lib/compiler/sources.coax (SU_revision_text).
static std::string read_bytes(const std::string &path) {
  FILE *f = fopen(path.c_str(), "rb");
  if (!f) return "";
  std::string out; char buffer[65536]; size_t n;
  while ((n = fread(buffer, 1, sizeof buffer, f)) > 0) out.append(buffer, n);
  fclose(f);
  return out;
}
// A declaration's exact authored range: unit-relative byte offsets of its
// first and one-past-last token, their lines and the sha256 of those bytes.
// A generated declaration has no authored range; it names its directive.
static std::string span_json(const Source *src, Loc loc, int32_t end) {
  for (const GeneratedRegion &region : src->generated)
    if (loc.offset >= region.start && loc.offset < region.end) {
      const SourceUnit *u = source_unit_at(src, region.directive);
      return "\"span\":null,\"origin\":{\"directive\":\"#import_proto\",\"unit\":" + (u ? json_string(u->canonical) : std::string("null")) +
             ",\"line\":" + std::to_string(source_point(src, region.directive).loc.line) + "}";
    }
  const SourceUnit *u = source_unit_at(src, loc);
  if (!u || end <= loc.offset || loc.offset < u->begin || end > u->end || (size_t)(end - u->begin) > u->text.size())
    return "\"span\":null,\"origin\":{\"unavailable\":\"no exact authored range is recorded for this declaration\"}";
  const int32_t start = loc.offset - u->begin, stop = end - u->begin;
  int end_line = 1;
  for (int32_t i = 0; i < stop; i++) end_line += u->text[(size_t)i] == '\n';
  const std::string bytes = u->text.substr((size_t)start, (size_t)(stop - start));
  return "\"span\":{\"start\":" + std::to_string(start) + ",\"end\":" + std::to_string(stop) + ",\"start_line\":" +
         std::to_string(source_point(src, loc).loc.line) + ",\"end_line\":" + std::to_string(end_line) +
         ",\"sha256\":" + json_string(debug_source_hash(bytes)) + "},\"origin\":\"authored\"";
}
static std::string g_target = "native-lp64";
static std::string target_json() {
  const auto t = CK_target({g_target.data(), (int64_t)g_target.size()});
  auto text = [](coax_string v) { return json_string(std::string(v.data, (size_t)v.count)); };
  return "\"target\":{\"name\":" + text(t.name) + ",\"data_model\":" + text(t.data_model) + ",\"pointer\":{\"size\":" + std::to_string(t.pointer_size) +
         ",\"align\":" + std::to_string(t.pointer_alignment) + "},\"count\":{\"size\":" + std::to_string(t.count_size) + ",\"align\":" +
         std::to_string(t.count_alignment) + "},\"view\":{\"size\":" + std::to_string(t.view_size) + ",\"align\":" + std::to_string(t.view_alignment) +
         "},\"scalars\":[" + [] {
           std::string rows;
           for (int id : {2, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}) {
             const auto b = CK_builtin(id);
             rows += std::string(rows.empty() ? "" : ",") + "{\"type\":" + json_string(std::string(b.name.data, (size_t)b.name.count)) +
                     ",\"size\":" + std::to_string(b.size) + ",\"align\":" + std::to_string(b.alignment) + "}";
           }
           return rows;
         }() + "],\"calling_convention\":" + text(t.calling_convention) + "}";
}
static std::string modules_report(const Source *src, const File *file, const EmitOptions &) {
  const size_t n = src->units.size();
  std::vector<std::string> hash(n);
  for (size_t i = 0; i < n; i++) hash[i] = unit_text_sha(*src->units[i]);
  auto revision_of = [&](uint8_t kind, std::vector<std::string> own, std::vector<std::string> deps) {
    std::sort(own.begin(), own.end()); std::sort(deps.begin(), deps.end());
    std::vector<coax_string> a, b;
    for (const auto &d : own) a.push_back({d.data(), (int64_t)d.size()});
    for (const auto &d : deps) b.push_back({d.data(), (int64_t)d.size()});
    std::vector<uint8_t> out(64 + 65 * (own.size() + deps.size()));
    int64_t len = SU_revision_text(kind, {a.data(), (int64_t)a.size()}, {b.data(), (int64_t)b.size()}, {out.data(), (int64_t)out.size()});
    return len < 0 ? std::string() : debug_source_hash(std::string((const char *)out.data(), (size_t)len));
  };
  std::vector<std::string> descriptor_hashes;
  for (const auto &path : src->descriptor_inputs) descriptor_hashes.push_back(debug_source_hash(read_bytes(path)));
  std::map<std::string, size_t> owner_unit;
  for (size_t i = 0; i < n; i++) if (src->units[i]->claims) owner_unit[src->units[i]->module] = i;
  std::map<std::string, bool> generated_in;
  for (const GeneratedRegion &region : src->generated) {
    const SourceUnit *u = source_unit_at(src, region.directive);
    if (u && !u->module.empty()) generated_in[u->module] = true;
  }
  std::map<std::string, std::string> content, revision;
  std::map<std::string, std::vector<std::string>> dep_json;
  std::map<std::string, int> state;
  std::function<std::string(const std::string &)> module_revision = [&](const std::string &m) -> std::string {
    if (state[m] == 2) return revision[m];
    if (state[m] == 1) return "";  // unreachable: a module graph cannot cycle (E0602, E0606, E0607)
    state[m] = 1;
    std::vector<std::string> own, deps, rows;
    std::vector<bool> seen(n, false);
    std::function<void(size_t)> walk = [&](size_t u) {
      for (int32_t c : src->units[u]->loads) {
        const SourceUnit *child = src->units[(size_t)c].get();
        if (child->module == m || seen[(size_t)c]) continue;
        seen[(size_t)c] = true;
        if (!child->module.empty()) {
          std::string r = module_revision(child->module);
          deps.push_back(r);
          rows.push_back("{\"module\":" + json_string(child->module) + ",\"revision\":" + json_string(r) + "}");
        } else {
          deps.push_back(hash[(size_t)c]);
          rows.push_back("{\"unit\":" + json_string(child->canonical) + ",\"sha256\":" + json_string(hash[(size_t)c]) + "}");
          walk((size_t)c);
        }
      }
    };
    for (size_t i = 0; i < n; i++) if (src->units[i]->module == m) { own.push_back(hash[i]); walk(i); }
    if (generated_in[m]) for (size_t i = 0; i < descriptor_hashes.size(); i++) {
      deps.push_back(descriptor_hashes[i]);
      rows.push_back("{\"descriptor\":" + json_string(src->descriptor_inputs[i]) + ",\"sha256\":" + json_string(descriptor_hashes[i]) + "}");
    }
    content[m] = revision_of(0, own, {});
    revision[m] = revision_of(1, {content[m]}, deps);
    std::sort(rows.begin(), rows.end());
    dep_json[m] = rows;
    state[m] = 2;
    return revision[m];
  };
  std::string out = "{\"schema\":\"coax.modules.v1\",\"profile\":{\"execution_profile\":" + json_string(file->execution_profile) +
                    ",\"run_steps\":" + std::to_string(file->run_steps) + "},\"modules\":[";
  bool first = true;
  for (const auto &entry : owner_unit) {
    const std::string &m = entry.first;
    module_revision(m);
    out += std::string(first ? "" : ",") + "{\"id\":" + json_string(m) + ",\"owner_unit\":" + json_string(src->units[entry.second]->canonical) + ",\"members\":[";
    first = false;
    bool f2 = true;
    for (size_t i = 0; i < n; i++) if (src->units[i]->module == m) {
      out += std::string(f2 ? "" : ",") + "{\"path\":" + json_string(src->units[i]->canonical) + ",\"sha256\":" + json_string(hash[i]) + "}";
      f2 = false;
    }
    // A sealed module's public API: its #export names, sorted; null when every
    // declaration stays visible (no list).
    std::vector<std::string> names;
    for (size_t i = 0; i < n; i++) if (src->units[i]->module == m) for (const auto &e : src->units[i]->exports) names.push_back(e.name);
    std::sort(names.begin(), names.end());
    std::string exports = names.empty() ? "null" : "[";
    for (size_t i = 0; i < names.size(); i++) exports += (i ? "," : "") + json_string(names[i]);
    if (!names.empty()) exports += "]";
    out += "],\"exports\":" + exports + ",\"content_revision\":" + json_string(content[m]) + ",\"dependencies\":[";
    f2 = true;
    for (const auto &row : dep_json[m]) { out += std::string(f2 ? "" : ",") + row; f2 = false; }
    out += "],\"revision\":" + json_string(revision[m]) + "}";
  }
  out += "],\"declarations\":[";
  std::string legacy, generated;
  first = true;
  auto decl = [&](uint8_t kind, Str name, Loc loc, int32_t end) {
    static const char *KINDS[] = {"proc", "struct", "enum", "const"};
    const SourceUnit *u = source_unit_at(src, loc);
    bool gen = false;
    for (const GeneratedRegion &region : src->generated) gen = gen || (loc.offset >= region.start && loc.offset < region.end);
    std::string row = "{\"kind\":\"" + std::string(KINDS[kind]) + "\",\"name\":" + json_string(to_std(name)) + "," + span_json(src, loc, end);
    if (gen) generated += std::string(generated.empty() ? "" : ",") + row + "}";
    std::string id = declaration_id(src, kind, name, loc);
    if (id.empty()) { legacy += std::string(legacy.empty() ? "" : ",") + row + ",\"unit\":" + (u ? json_string(u->canonical) : "null") + "}"; return; }
    out += std::string(first ? "" : ",") + "{\"id\":" + json_string(id) + ",\"module\":" + json_string(u->module) +
           ",\"revision\":" + json_string(revision[u->module]) + ",\"generated\":" + (gen ? "true" : "false") + "," + span_json(src, loc, end) + "}";
    first = false;
  };
  for (const StructDecl *d : file->structs) if (!d->origin) decl(1, d->name, d->loc, d->end);
  for (const StructDecl *d : file->generic_structs) decl(1, d->name, d->loc, d->end);
  for (const EnumDecl *d : file->enums) decl(2, d->name, d->loc, d->end);
  for (const ConstDecl *d : file->constants) decl(3, d->name, d->loc, d->end);
  for (const ProcDecl *d : file->procs) if (!d->origin) decl(0, d->name, d->loc, d->end);
  for (const ProcDecl *d : file->generics) decl(0, d->name, d->loc, d->end);
  std::string legacy_units;
  for (size_t i = 0; i < n; i++) if (src->units[i]->module.empty())
    legacy_units += std::string(legacy_units.empty() ? "" : ",") + "{\"path\":" + json_string(src->units[i]->canonical) + ",\"sha256\":" + json_string(hash[i]) + "}";
  return out + "]," + target_json() + ",\"unavailable\":{\"declaration_revisions\":\"revisions are module-scoped; each declaration's span sha256 is its exact authored content\"" +
         ",\"legacy_units\":[" + legacy_units + "],\"legacy_declarations\":[" + legacy + "],\"generated_declarations\":[" + generated + "]}}\n";
}

// `coax deps FILE --lowering` (schema coax.lowering.v1): the ordered lowering
// of each procedure in the eligible subset, read from the same decisions the
// C emitter makes (lowering_sequenced, lowering_place_first,
// lowering_compound_staged over the checked graph's CK_effects). Operations
// are listed in execution order: operands, then the operation and its trap.
static std::string g_lower_proc;
static std::string tok_text(Tok t) {
  auto v = LX_name((uint32_t)t);
  std::string n(v.data, (size_t)v.count);
  return n.size() >= 2 && n.front() == '\'' && n.back() == '\'' ? n.substr(1, n.size() - 2) : n;
}
static bool legacy_sum_procedure(const ProcDecl *proc);
struct LoweringReport {
  const Source *src;
  const File *file;
  LoweringPolicy policy;
  std::string ops, unsupported;
  bool first = true;
  std::vector<std::pair<int, int>> defers;  // (block depth, line)
  int depth = 0;
  std::string at(Loc loc) {
    auto p = source_point(src, loc);
    const SourceUnit *u = source_unit_at(src, loc);
    return "\"unit\":" + (u ? json_string(u->canonical) : std::string("null")) + ",\"line\":" + std::to_string(p.loc.line) +
           ",\"col\":" + std::to_string(p.loc.col);
  }
  static std::string effects(uint8_t e, LoweringPolicy p) {
    std::string out = "[";
    if (e & 1) out += "\"call\"";
    if (e & 2) out += std::string(out.size() > 1 ? "," : "") + "\"trap\"";
    if ((e & 4) && !p.wrapping) out += std::string(out.size() > 1 ? "," : "") + "\"overflow\"";
    return out + "]";
  }
  void op(const std::string &what, Loc loc, const std::string &extra = "") {
    ops += std::string(first ? "" : ",") + "{\"op\":" + json_string(what) + "," + at(loc) + extra + "}";
    first = false;
  }
  void cleanup(Loc loc, int down_to) {
    std::string lines;
    for (size_t i = defers.size(); i-- > 0;)
      if (defers[i].first >= down_to) lines += std::string(lines.empty() ? "" : ",") + std::to_string(defers[i].second);
    if (!lines.empty()) op("cleanup", loc, ",\"defers\":[" + lines + "]");
  }
  void expr(const Expr *e) {
    if (!e || unsupported.size()) return;
    if (e->kind == ExprKind::run) { unsupported = "#run expressions are not in the lowering subset"; return; }
    if (e->kind == ExprKind::sum || e->kind == ExprKind::some ||
        e->kind == ExprKind::null_ || e->kind == ExprKind::try_ ||
        e->kind == ExprKind::or_else) {
      unsupported = "tagged values and recoverable flow require a sum-capable lowering profile";
      return;
    }
    std::vector<const Expr *> operands;
    for (const Expr *x : {e->lhs, e->rhs, e->third}) if (x) operands.push_back(x);
    for (const Expr *a : e->args) operands.push_back(a);
    for (const FieldInit &f : e->fields) if (f.value) operands.push_back(f.value);
    for (const Expr *x : operands) expr(x);
    const uint8_t own = e->own_effects;
    std::string name;
    switch (e->kind) {
      case ExprKind::index: name = "index"; break;
      case ExprKind::slice: name = "slice"; break;
      case ExprKind::call: name = e->proc ? "call" : "intrinsic"; break;
      case ExprKind::binary: name = std::string("binary ") + tok_text(e->op); break;
      case ExprKind::unary: name = std::string("unary ") + tok_text(e->op); break;
      case ExprKind::cast: name = "cast"; break;
      case ExprKind::struct_lit: name = "struct literal"; break;
      case ExprKind::array_lit: name = "array literal"; break;
      default: return;
    }
    if (!own && operands.size() < 2) return;
    std::string extra = ",\"effects\":" + effects(own, policy);
    if (operands.size() >= 2) extra += std::string(",\"sequenced\":") + (lowering_sequenced(file, operands, policy) ? "true" : "false");
    if (e->kind == ExprKind::call && e->proc) {
      std::string id = declaration_id(src, 0, e->proc->name, e->proc->loc);
      extra += ",\"calls\":" + (id.empty() ? json_string(to_std(e->proc->name)) : json_string(id));
    }
    op(name, e->loc, extra);
  }
  void stmt(const Stmt *s) {
    if (!s || unsupported.size()) return;
    switch (s->kind) {
      case StmtKind::block: {
        depth++;
        for (const Stmt *x : s->body) stmt(x);
        // A block that ends in return already ran its cleanup there.
        if (s->body.count == 0 || s->body[s->body.count - 1]->kind != StmtKind::ret) cleanup(s->loc, depth);
        while (!defers.empty() && defers.back().first >= depth) defers.pop_back();
        depth--;
        break;
      }
      case StmtKind::expr: expr(s->expr); break;
      case StmtKind::var: expr(s->expr); op("define", s->loc, ",\"name\":" + json_string(to_std(s->name))); break;
      case StmtKind::assign:
        if (s->op == Tok::equal) {
          bool first_place = lowering_place_first(file, s->target, s->expr, policy);
          expr(s->target); expr(s->expr);
          op("assign", s->loc, std::string(",\"place_first\":") + (first_place ? "true" : "false"));
        } else {
          bool staged = lowering_compound_staged(file, s->target, s->expr, policy);
          expr(s->target); expr(s->expr);
          op(std::string("compound ") + tok_text(s->op), s->loc,
             std::string(",\"place_once\":true,\"staged\":") + (staged ? "true" : "false") + ",\"effects\":" +
             effects(s->own_effects, policy));
        }
        break;
      case StmtKind::ret: expr(s->expr); cleanup(s->loc, 1); op("return", s->loc); break;
      case StmtKind::if_: expr(s->expr); op("branch", s->loc); stmt(s->then_); stmt(s->else_); break;
      case StmtKind::while_: expr(s->expr); op("loop", s->loc); stmt(s->then_); break;
      case StmtKind::defer: defers.push_back({depth, source_point(src, s->loc).loc.line}); op("defer", s->loc); break;
      case StmtKind::break_: op("break", s->loc); break;
      case StmtKind::continue_: op("continue", s->loc); break;
      case StmtKind::for_range: case StmtKind::for_each: unsupported = "for loops are not in the lowering subset"; break;
      case StmtKind::assert_: unsupported = "#assert statements are not in the lowering subset"; break;
      case StmtKind::switch_: unsupported = "switch requires a sum-capable lowering profile"; break;
      case StmtKind::transaction_: unsupported = "#transaction requires an undo-aware lowering profile"; break;
      case StmtKind::lease_: unsupported = "#lease requires a region-aware lowering profile"; break;
      case StmtKind::parallel_for: unsupported = "parallel_for requires a worker-pool lowering profile"; break;
    }
  }
};
static std::string lowering_report(const Source *src, const File *file, const EmitOptions &opts) {
  const LoweringPolicy policy{opts.wrapping, true};
  std::string out = "{\"schema\":\"coax.lowering.v1\"," + target_json() + ",\"arithmetic\":" +
                    json_string(opts.wrapping ? "wrapping" : "checked") + ",\"procedures\":[";
  bool first = true;
  for (const ProcDecl *p : file->procs) {
    if (p->origin) continue;  // instances share their template's name; not reported yet
    if (!g_lower_proc.empty() && to_std(p->name) != g_lower_proc) continue;
    std::string id = declaration_id(src, 0, p->name, p->loc);
    std::string row = "{\"name\":" + json_string(to_std(p->name)) + ",\"id\":" + (id.empty() ? "null" : json_string(id)) + "," +
                      span_json(src, p->loc, p->end);
    if (p->foreign || !p->body) row += ",\"eligible\":false,\"reason\":\"no Coax body\"}";
    else {
      LoweringReport r{src, file, policy};
      if (legacy_sum_procedure(p)) r.unsupported = "tagged values and exhaustive switch require a sum-capable lowering profile";
      else if (p->contracts.count > 0) r.unsupported = "procedure contracts are not in the lowering subset";
      else r.stmt(p->body);
      if (r.unsupported.size()) row += ",\"eligible\":false,\"reason\":" + json_string(r.unsupported) + "}";
      else row += ",\"eligible\":true,\"operations\":[" + r.ops + "]}";
    }
    out += std::string(first ? "" : ",") + row;
    first = false;
  }
  return out + "]}\n";
}

static std::string declarations_report(const Source *src, const File *file) {
  std::string out = "{\"schema\":\"coax.declarations.v1\",\"units\":[";
  bool first = true;
  for (const auto &unit : src->units) {
    out += std::string(first ? "" : ",") + "{\"path\":" + json_string(unit->canonical) + ",\"module\":" +
           (unit->module.empty() ? "null" : json_string(unit->module)) + ",\"claims\":" + (unit->claims ? "true" : "false") + "}";
    first = false;
  }
  DeclarationReport refs{src};
  out += "],\"declarations\":[";
  first = true;
  auto decl = [&](uint8_t kind, Str name, Loc loc, int32_t end) {
    static const char *KINDS[] = {"proc", "struct", "enum", "const"};
    bool generated = false;
    for (const GeneratedRegion &region : src->generated) generated = generated || (loc.offset >= region.start && loc.offset < region.end);
    out += std::string(first ? "" : ",") + "{\"kind\":\"" + KINDS[kind] + "\",\"name\":" + json_string(to_std(name)) +
           ",\"id\":" + refs.id_json(kind, name, loc) + ",\"unit\":" + refs.unit_json(loc) +
           ",\"line\":" + std::to_string(source_point(src, loc).loc.line) + ",\"generated\":" + (generated ? "true" : "false") + "," + span_json(src, loc, end) + "}";
    first = false;
  };
  for (const StructDecl *d : file->structs) if (!d->origin) decl(1, d->name, d->loc, d->end);
  for (const StructDecl *d : file->generic_structs) decl(1, d->name, d->loc, d->end);
  for (const EnumDecl *d : file->enums) decl(2, d->name, d->loc, d->end);
  for (const ConstDecl *d : file->constants) decl(3, d->name, d->loc, d->end);
  for (const ProcDecl *d : file->procs) if (!d->origin) decl(0, d->name, d->loc, d->end);
  for (const ProcDecl *d : file->generics) decl(0, d->name, d->loc, d->end);
  for (const StructDecl *d : file->structs) {
    if (d->origin) continue;  // an instance's uses are its template's
    std::string from = refs.id_json(1, d->name, d->loc);
    for (const Field &f : d->fields) { refs.type(from, f.type, f.loc); refs.expr(from, f.init); }
    for (const ContractClause &c : d->invariants) refs.expr(from, c.expr);
  }
  for (const EnumDecl *d : file->enums) {
    std::string from = refs.id_json(2, d->name, d->loc);
    for (const EnumMember &m : d->members) refs.expr(from, m.value);
  }
  for (const ConstDecl *d : file->constants) { std::string from = refs.id_json(3, d->name, d->loc); refs.type(from, d->type, d->loc); refs.expr(from, d->expr); }
  for (const ProcDecl *d : file->procs) {
    if (d->origin) continue;  // an instance's uses are its template's
    std::string from = refs.id_json(0, d->name, d->loc);
    for (const Param &p : d->params) refs.type(from, p.type, p.loc);
    refs.type(from, d->ret, d->loc);
    if (d->ref_of && d->ref_of->target) refs.reference(from, 0, d->ref_of->target->name, d->ref_of->target->loc, d->ref_of->target_loc);
    for (const ContractClause &c : d->contracts) refs.expr(from, c.expr);
    refs.stmt(from, d->body);
  }
  return out + "],\"references\":[" + refs.text + "]," + target_json() + "}\n";
}

// Library checks (ax-library-check-cache). A compile that emits C, a header
// or nothing (coax c, header, build, lib, run, check, metal, cuda) checks each
// loaded unit's #test and #forall bodies in that unit's own #load closure, not
// in every consumer, and records the result. A unit whose checks pass there is
// a library for this compile: its check bodies are left out of the consumer's
// input, so the consumer doesn't check them again or emit the instances and
// types only they reach. A unit that doesn't check on its own (a part that
// uses its loader's names, or a check with an error) keeps today's behavior:
// the consumer checks its bodies in place and reports any error there. The
// root's own checks, and those of a unit whose #load closure has an
// #authority unit or an #import_proto, are never left out. When the program
// has an #authority unit, its compile runs every check, so a library's
// verdict there also requires its checks to pass when run, with the budgets
// the compile would give them.
//
// The verdict for a unit is stored in ~/.cache/coax-check ($COAX_CHECK_CACHE)
// under the SHA-256 of the compiler binary, the options that change checking,
// and each closure unit's path relative to the unit and its SHA-256. A
// standalone check runs in a forked child, so its storage and diagnostics never
// reach the consumer; the child exits 0 when the unit checks. Build-only stage0
// can't hash, so it keeps verdicts only while it runs. Either way the verdict is
// the same, so the emitted C is the same with and without the cache.
static bool g_library_checks = false;     // set by compile() for C, header and check output
static bool g_no_check_cache = false;     // --no-check-cache: bypass check-cache reads and writes
static std::map<std::string, bool> g_library_verdicts;  // canonical unit -> checks standalone (this process)
static std::string executable_path();
static bool check_cache_disabled();
static bool serve_find_cutoff(const std::string &key, std::string *out);
static void serve_keep_cutoff(const std::string &key, const std::string &val);
// The resident compiler (serve.cpp): a request's path to the binary and the
// binary's SHA-256 when the resident knows it.
static const std::string &serve_executable();
static const std::string &serve_compiler();
static void serve_compiler_known(const std::string &sha);
static bool front_end(const char *path, Source *src, Arena *arena, File *file, const EmitOptions &opts, int library,
                      bool run_checks, bool mutation_lowering, struct QueryParsed *parsed);

static std::string library_cache_dir() {
  if (check_cache_disabled()) return "";
  const char *env = getenv("COAX_CHECK_CACHE");
  const char *home = getenv("HOME");
  return env && *env ? env : std::string(home && *home ? home : "/tmp") + "/.cache/coax-check";
}

// The check cache is bounded (ax-check-cache-bound): it keeps at most
// $COAX_CHECK_CACHE_FILES records (default 65,536) and $COAX_CHECK_CACHE_BYTES
// bytes (default 2 GiB). A record that is gone only costs the work it saved.
//
// No compile walks the cache to learn its size (#13307: at 57,000 records each
// exit's walk took minutes on a busy Mac). The cache's account, .account in its
// directory, holds its record count and bytes. Every record is put in place
// under the account's flock (check_cache_put), which also adds the record to
// the account (a replaced record adds only its change in size), so concurrent
// compiles keep it exact. When a put leaves the account over a limit, or finds
// no account, the compile starts `coax check-cache evict DIR --background`, a
// detached process, at most once a minute. That process, one at a time (the
// flock on .evict), walks the cache, removes the least recently used records (by
// modification time; a record read is touched) until at most 7/8 of each limit
// is left, so the next walk is thousands of records away, removes any temporary
// file older than an hour, and writes the account from what it found plus what
// was put meanwhile. An account that is lost or wrong only causes a walk or a
// late one, never a wrong answer: no compile reads the account to answer a
// check. $COAX_CHECK_CACHE_EVICT=inline evicts in the compile itself, when it
// ends (as compiles did before #13307: the checks of the limit use it), and
// $COAX_CHECK_CACHE_TRACE=FILE appends a line for each eviction step.
// Forked children leave with _exit and evict nothing at exit.
static uint64_t cache_limit(const char *name, uint64_t fallback) {
  uint64_t v = 0;
  const char *env = getenv(name);
  return env && parse_count(env, &v) ? v : fallback;
}
static uint64_t check_cache_files_limit() { return cache_limit("COAX_CHECK_CACHE_FILES", 65536); }
static uint64_t check_cache_bytes_limit() { return cache_limit("COAX_CHECK_CACHE_BYTES", 2048ull << 20); }
static void check_cache_trace(const std::string &line) {
  const char *path = getenv("COAX_CHECK_CACHE_TRACE");
  if (!path || !*path) return;
  const int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
  if (fd < 0) return;
  const std::string text = line + " pid=" + std::to_string(getpid()) + "\n";
  ssize_t n = write(fd, text.data(), text.size());
  (void)n;
  close(fd);
}
struct CacheAccount { bool known = false; uint64_t records = 0, bytes = 0; };
static const char CACHE_ACCOUNT_SCHEMA[] = "coax.check-cache-account.v1";
// The account in fd (held under its flock); not known when empty or unreadable.
static CacheAccount cache_account_read(int fd) {
  CacheAccount a;
  char buf[128];
  const ssize_t n = pread(fd, buf, sizeof buf - 1, 0);
  if (n <= 0) return a;
  buf[n] = 0;
  char schema[64];
  unsigned long long records = 0, bytes = 0;
  if (sscanf(buf, "%63s %llu %llu", schema, &records, &bytes) == 3 && std::string(schema) == CACHE_ACCOUNT_SCHEMA) {
    a.known = true;
    a.records = records;
    a.bytes = bytes;
  }
  return a;
}
// Writes the account at fixed width, so a rewrite never leaves an old tail.
static void cache_account_write(int fd, const CacheAccount &a) {
  char buf[128];
  const int n = a.known ? snprintf(buf, sizeof buf, "%s %020llu %020llu\n", CACHE_ACCOUNT_SCHEMA, (unsigned long long)a.records, (unsigned long long)a.bytes)
                        : snprintf(buf, sizeof buf, "%s unknown\n", CACHE_ACCOUNT_SCHEMA);
  if (n > 0 && pwrite(fd, buf, (size_t)n, 0) == n && ftruncate(fd, n) == 0) return;
}
static int cache_account_open(const std::string &dir) {
  const int fd = open((dir + "/.account").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
  if (fd < 0) return -1;
  if (flock(fd, LOCK_EX) != 0) { close(fd); return -1; }
  return fd;
}
static bool cache_account_over(const CacheAccount &a) {
  return !a.known || a.records > check_cache_files_limit() || a.bytes > check_cache_bytes_limit();
}
static uint64_t cache_apply(uint64_t base, int64_t delta) {
  if (delta < 0 && (uint64_t)(-delta) > base) return 0;
  return base + (uint64_t)delta;
}

static int check_cache_evict(const std::string &dir, bool wait, bool background);
static std::string *g_check_cache_inline = nullptr;  // the cache to evict when this process ends (inline mode)
static void check_cache_evict_at_exit() {
  if (g_check_cache_inline) check_cache_evict(*g_check_cache_inline, true, false);
  g_check_cache_inline = nullptr;
}
// When a command ends (finish_profile): before a resident's request answers its
// client, so the client sees the evicted cache; atexit covers an early exit().
static void check_cache_finish() { check_cache_evict_at_exit(); }
static void check_cache_inline(const std::string &dir) {
  static bool registered = false;
  if (!g_check_cache_inline) g_check_cache_inline = new std::string(dir);
  if (!registered) { registered = true; atexit(check_cache_evict_at_exit); }
}
// A put left the cache over a limit, or found no account: evict, at most once a
// minute a process.
static void check_cache_over(const std::string &dir) {
  const char *mode = getenv("COAX_CHECK_CACHE_EVICT");
  if (mode && std::string(mode) == "inline") {
    check_cache_inline(dir);
    return;
  }
  static std::chrono::steady_clock::time_point last;
  static bool started = false;
  const auto now = std::chrono::steady_clock::now();
  if (started && now - last < std::chrono::seconds(60)) return;
  started = true;
  last = now;
  // An eviction already running will write the account: start none.
  const int fd = open((dir + "/.evict").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
  if (fd < 0) return;
  const bool busy = flock(fd, LOCK_EX | LOCK_NB) != 0;
  close(fd);
  if (busy) { check_cache_trace("busy"); return; }
  const std::string self = executable_path();
  if (self.empty()) return;
  // Detached: its own process group (a timeout's kill of the compile's group
  // misses it), /dev/null for 0, 1 and 2 (no pipe waits for it), and it closes
  // every other descriptor first (no build-worker token goes with it).
  posix_spawn_file_actions_t actions;
  posix_spawn_file_actions_init(&actions);
  posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0);
  posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0);
  posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0);
  posix_spawnattr_t attr;
  posix_spawnattr_init(&attr);
  posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
  posix_spawnattr_setpgroup(&attr, 0);
  std::string a0 = self, a1 = "check-cache", a2 = "evict", a3 = dir, a4 = "--background";
  char *argv[] = {a0.data(), a1.data(), a2.data(), a3.data(), a4.data(), nullptr};
  pid_t pid = 0;
  const int rc = posix_spawn(&pid, self.c_str(), &actions, &attr, argv, environ);
  posix_spawn_file_actions_destroy(&actions);
  posix_spawnattr_destroy(&attr);
  check_cache_trace(rc == 0 ? "spawn" : "spawn-failed");
  if (rc != 0) check_cache_inline(dir);
}

// Puts the record written to temp (size bytes) at path, in dir, and adds it to
// the account, both under the account's flock. False (and temp removed) when
// the rename fails.
static bool check_cache_put(const std::string &dir, const std::string &temp, const std::string &path, uint64_t size) {
  const int fd = cache_account_open(dir);
  struct stat old;
  const bool replaced = lstat(path.c_str(), &old) == 0 && S_ISREG(old.st_mode);
  if (std::rename(temp.c_str(), path.c_str()) != 0) {
    unlink(temp.c_str());
    if (fd >= 0) close(fd);
    return false;
  }
  if (fd < 0) { check_cache_over(dir); return true; }  // no account: a walk will make one
  CacheAccount a = cache_account_read(fd);
  if (a.known) {
    a.records += replaced ? 0 : 1;
    a.bytes = cache_apply(a.bytes, (int64_t)size - (replaced ? (int64_t)old.st_size : 0));
    cache_account_write(fd, a);
  }
  close(fd);  // the flock goes with it
  if (cache_account_over(a)) check_cache_over(dir);
  return true;
}

// The walk (see above). wait: wait for a running eviction (else leave it to
// that one). Returns 0, or 1 when the cache can't be read.
static int check_cache_evict(const std::string &dir, bool wait, bool background) {
  const int lock = open((dir + "/.evict").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
  if (lock < 0) return 1;
  if (flock(lock, wait ? LOCK_EX : LOCK_EX | LOCK_NB) != 0) { close(lock); check_cache_trace("busy"); return 0; }
  const uint64_t files = check_cache_files_limit(), bytes = check_cache_bytes_limit();
  CacheAccount before;
  {
    const int fd = cache_account_open(dir);
    if (fd >= 0) { before = cache_account_read(fd); close(fd); }
  }
  // Another eviction may have finished since this one was asked for.
  if (!cache_account_over(before)) { close(lock); check_cache_trace("under"); return 0; }
  if (!before.known) {
    // Start the account at nothing, so what is put while this walks is counted
    // (a record put and also seen here counts twice: an early next walk, never
    // a cache past its limit).
    const int fd = cache_account_open(dir);
    if (fd >= 0) {
      before.known = true;
      cache_account_write(fd, before);
      close(fd);
    }
  }
  struct Entry { int64_t when; std::string name; uint64_t size; };
  std::vector<Entry> entries;
  uint64_t total = 0;
  DIR *d = opendir(dir.c_str());
  if (!d) { close(lock); return 1; }
  const int dfd = dirfd(d);
  const time_t now = time(nullptr);
  size_t scanned = 0;
  while (const struct dirent *e = readdir(d)) {
    const std::string name = e->d_name;
    if (name == "." || name == ".." || name == ".account" || name == ".evict") continue;
    scanned++;
    struct stat st;
    if (fstatat(dfd, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode)) continue;
    if (name[0] == '.') {  // a temporary file a writer left
      if (now - st.st_mtime > 3600) unlinkat(dfd, name.c_str(), 0);
      continue;
    }
#ifdef __APPLE__
    const int64_t when = (int64_t)st.st_mtimespec.tv_sec * 1000000000 + st.st_mtimespec.tv_nsec;
#else
    const int64_t when = (int64_t)st.st_mtim.tv_sec * 1000000000 + st.st_mtim.tv_nsec;
#endif
    entries.push_back({when, name, (uint64_t)st.st_size});
    total += (uint64_t)st.st_size;
  }
  size_t left = entries.size(), removed = 0;
  if (left > files || total > bytes) {
    // Down to 7/8 of each limit, so the next walk is an eighth of the cache away.
    const uint64_t keep_files = files - files / 8, keep_bytes = bytes - bytes / 8;
    std::sort(entries.begin(), entries.end(), [](const Entry &a, const Entry &b) { return a.when != b.when ? a.when < b.when : a.name < b.name; });
    for (const Entry &e : entries) {
      if (left <= keep_files && total <= keep_bytes) break;
      if (unlinkat(dfd, e.name.c_str(), 0) == 0 || errno == ENOENT) { left--; total -= e.size; removed++; }
    }
  }
  closedir(d);
  // What was put while this walked is in the account's change since it began;
  // a record put and also seen here counts twice, which only brings the next
  // walk sooner.
  const int fd = cache_account_open(dir);
  if (fd >= 0) {
    const CacheAccount now_account = cache_account_read(fd);
    CacheAccount a;
    a.known = true;
    a.records = left;
    a.bytes = total;
    if (before.known && now_account.known) {
      a.records = cache_apply(a.records, (int64_t)now_account.records - (int64_t)before.records);
      a.bytes = cache_apply(a.bytes, (int64_t)now_account.bytes - (int64_t)before.bytes);
    }
    cache_account_write(fd, a);
    close(fd);
  }
  check_cache_trace("walk scanned=" + std::to_string(scanned) + " removed=" + std::to_string(removed) + " left=" + std::to_string(left) +
                    std::string(background ? " background" : ""));
  close(lock);  // after the trace, so one who waited on the lock reads this walk's line
  return 0;
}

// coax check-cache [DIR]                the account: records and bytes, and the limits
// coax check-cache evict [DIR]          evict now if the cache is over a limit (waits for a running eviction)
// coax check-cache evict DIR --background   what a compile starts: never waits, prints nothing
static int usage();
static int check_cache_command(int argc, char **argv) {
  const bool evict = argc >= 3 && std::string(argv[2]) == "evict";
  const int at = evict ? 3 : 2;
  const bool background = evict && argc == 5 && std::string(argv[4]) == "--background";
  if (argc > at + 1 + (background ? 1 : 0)) return usage();
  const std::string dir = argc > at ? std::string(argv[at]) : library_cache_dir();
  if (background) {
    // Leave the compile's descriptors (its build-worker tokens) behind.
    struct rlimit rl;
    const int top = getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY && rl.rlim_cur < 65536 ? (int)rl.rlim_cur : 65536;
    for (int fd = 3; fd < top; fd++) close(fd);
    return check_cache_evict(dir, false, true);
  }
  if (evict) {
    const int rc = check_cache_evict(dir, true, false);
    if (rc != 0) fprintf(stderr, "coax check-cache: cannot read %s\n", dir.c_str());
    return rc;
  }
  CacheAccount a;
  struct stat st;
  if (stat((dir + "/.account").c_str(), &st) == 0) {
    const int fd = cache_account_open(dir);
    if (fd >= 0) { a = cache_account_read(fd); close(fd); }
  }
  printf("dir %s\n", dir.c_str());
  if (a.known) printf("records %llu\nbytes %llu\n", (unsigned long long)a.records, (unsigned long long)a.bytes);
  else printf("records unknown\nbytes unknown\n");
  printf("limit records %llu\nlimit bytes %llu\n", (unsigned long long)check_cache_files_limit(), (unsigned long long)check_cache_bytes_limit());
  return 0;
}

// The SHA-256 of this compiler's executable, once a process; "" in the
// build-only stage0, which can't hash itself and so keeps no verdicts.
// Hashing the executable takes most of a second, so a compile that keeps
// check verdicts starts it on a thread (compiler_hash_start) while its
// sources load and lex. compiler_hash waits for that thread, and so does
// every fork (pthread_atfork), so a child never inherits it half done. The
// thread and its result are never freed: a compile that stops early exits
// with it still running, and nothing it touches is destroyed at exit.
static std::thread *g_hash_thread = nullptr;
static std::string *g_hash_result = nullptr;
static void compiler_hash_join() {
  if (g_hash_thread && g_hash_thread->joinable()) g_hash_thread->join();
}
static void compiler_hash_start() {
#ifndef COAX_BOOTSTRAP_IMPORTER
  if (g_hash_thread || !serve_compiler().empty()) return;
  const std::string path = executable_path();
  g_hash_result = new std::string;
  g_hash_thread = new std::thread([path] { *g_hash_result = profile_file_hash(path); });
  pthread_atfork(compiler_hash_join, nullptr, nullptr);
#endif
}
static std::string compiler_hash() {
  static std::string hash;
  static bool known = false;
#ifndef COAX_BOOTSTRAP_IMPORTER
  if (!known) {
    compiler_hash_join();
    hash = !serve_compiler().empty() ? serve_compiler() : g_hash_result ? *g_hash_result : profile_file_hash(executable_path());
    serve_compiler_known(hash);
  }
#endif
  known = true;
  return hash;
}

// Writes record to dir/key through a temporary file, so a reader sees all of
// it or nothing.
static void cache_record(const std::string &dir, const std::string &key, const std::string &record) {
  std::error_code ec; static std::atomic<uint64_t> seq{0};
  if (dir.empty() || key.empty() || check_cache_disabled() || !(std::filesystem::create_directories(dir, ec), !ec || std::filesystem::is_directory(dir, ec))) return;
  const std::string temp = dir + "/." + key + "." + std::to_string(getpid()) + "." + std::to_string(++seq);
  if (write_file(temp, record)) check_cache_put(dir, temp, dir + "/" + key, record.size()); else unlink(temp.c_str());
}

std::string compiler_executable_hash() {
  return compiler_hash();
}

std::string const_cache_compiler_hash() {
  if (check_cache_disabled()) return "";
  const char *off = getenv("COAX_CONST_CACHE");
  if (off && (!strcmp(off, "0") || !strcmp(off, "off"))) return "";
  const std::string h = compiler_hash();
  return h.empty() ? "" : h + ":dev=" + std::to_string(g_native_opts.development);
}
bool const_cache_read(const std::string &key, std::string *out) {
  if (key.empty() || check_cache_disabled()) return false;
  if (serve_find_const(key, out)) return true;
  const std::string dir = library_cache_dir();
  if (dir.empty()) return false;
  const std::string path = dir + "/ct-" + key;
  if (!read_record(path, out)) return false;
  cache_touch(path);
  serve_keep_const(key, *out);
  return true;
}
void const_cache_write(const std::string &key, const std::string &data) {
  if (key.empty() || data.empty() || check_cache_disabled()) return;
  serve_keep_const(key, data);
  const std::string dir = library_cache_dir();
  if (!dir.empty()) cache_record(dir, "ct-" + key, data);
}

// The units unit `at` loads, directly or not, itself first, in a fixed order.
static std::vector<int32_t> library_closure(const Source *src, int32_t at) {
  std::vector<int32_t> out{at};
  std::set<int32_t> seen{at};
  for (size_t i = 0; i < out.size(); i++)
    for (int32_t next : src->units[(size_t)out[i]]->loads)
      if (seen.insert(next).second) out.push_back(next);
  return out;
}

// The cache key of unit `at`'s standalone check, or "" when there is none.
// Each unit is known by the SHA-256 of its tokens (kind, spelling, value:
// ReuseIndex::put), not its bytes, so a comment or a blank line changes no
// verdict (#13123); sums holds them by unit, "" for none.
static std::string fast_lexically_relative(const std::string &canonical, const std::string &base_dir) {
  if (canonical.empty() || base_dir.empty() || canonical[0] != '/' || base_dir[0] != '/') {
    return std::filesystem::path(canonical).lexically_relative(std::filesystem::path(base_dir)).string();
  }
  auto split = [](const std::string &p, std::vector<std::string_view> &parts) {
    size_t i = 0, n = p.size();
    while (i < n) {
      while (i < n && p[i] == '/') i++;
      size_t j = i;
      while (j < n && p[j] != '/') j++;
      if (j > i) parts.emplace_back(p.data() + i, j - i);
      i = j;
    }
  };
  std::vector<std::string_view> cp, bp;
  split(canonical, cp);
  split(base_dir, bp);
  size_t k = 0;
  while (k < cp.size() && k < bp.size() && cp[k] == bp[k]) k++;
  std::string out;
  for (size_t i = k; i < bp.size(); i++) { if (!out.empty()) out += '/'; out += ".."; }
  for (size_t i = k; i < cp.size(); i++) { if (!out.empty()) out += '/'; out.append(cp[i].data(), cp[i].size()); }
  return out.empty() ? "." : out;
}

static std::string library_key(const Source *src, int32_t at, const EmitOptions &opts, const std::string &compiler, bool run,
                               const std::vector<std::string> &sums, const std::vector<int32_t> *closure_override = nullptr) {
  if (compiler.empty()) return "";
  const std::string &canon = src->units[(size_t)at]->canonical;
  const size_t slash = canon.find_last_of('/');
  const std::string base = slash == std::string::npos ? std::string() : (slash == 0 ? std::string("/") : canon.substr(0, slash));
  std::string text = "coax.library-check.v2\n" + compiler + "\n" + (run ? "run\n" : "check\n");
  text += "run_steps=" + std::to_string(opts.run_steps) + " development=" + std::to_string(opts.development) +
          " wrapping=" + std::to_string(opts.wrapping) + " profile=" + std::to_string(opts.profile_identity) +
          " metal=" + std::to_string(opts.metal) + " cuda=" + std::to_string(opts.cuda) + " metal_compute=" +
          std::to_string(opts.metal_compute) + " quantity_device=" + std::to_string(opts.quantity_device) + native_key() +
          (g_check_slots ? " check_slots=" + std::to_string(g_check_slots) : std::string()) +
          (g_traversal_limit ? " traversal=" + std::to_string(g_traversal_limit) : std::string()) + "\n";
  std::vector<int32_t> owned_closure;
  const std::vector<int32_t> &closure = closure_override ? *closure_override : (owned_closure = library_closure(src, at));
  for (int32_t u : closure) {
    const SourceUnit &unit = *src->units[(size_t)u];
    const std::string &sha = (size_t)u < sums.size() ? sums[(size_t)u] : std::string();
    if (sha.empty()) return "";
    text += fast_lexically_relative(unit.canonical, base) + "\t" + sha + "\n";
  }
  return debug_source_hash(text);
}

static bool check_cache_disabled() { auto ev = [](const char *k) -> std::string_view { const char *v = getenv(k); return v ? v : ""; };
#ifndef COAX_BOOTSTRAP_IMPORTER
  return CCR_cache_disabled(g_no_check_cache, {ev("COAX_CHECK_CACHE").data(), (int64_t)ev("COAX_CHECK_CACHE").size()}, {ev("COAX_MUTATION_FULL").data(), (int64_t)ev("COAX_MUTATION_FULL").size()}, {ev("COAX_CTIR_LOCKSTEP").data(), (int64_t)ev("COAX_CTIR_LOCKSTEP").size()});
#else
  return g_no_check_cache || ev("COAX_CHECK_CACHE") == "0" || ev("COAX_CHECK_CACHE") == "off" || ev("COAX_CHECK_CACHE") == "false";
#endif
}
#ifndef COAX_BOOTSTRAP_IMPORTER
static_assert(sizeof(coax_t_CCH_RawTok) == sizeof(UnitToken) && offsetof(coax_t_CCH_RawTok, float_bits) == offsetof(UnitToken, float_bits) && sizeof(int) == 4);
static inline coax_string ag_sv(std::string_view s) { return {s.data(), (int64_t)s.size()}; }
static bool cutoff_read(const std::string &dir, const std::string &key, const char *schema, std::string *raw) { const std::string p = dir + "/" + key; struct stat st; int64_t br[2]; if (dir.empty() || key.empty() || check_cache_disabled() || stat(p.c_str(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > (32ll << 20) || !read_record(p, raw) || !CCR_verify_record(ag_sv(*raw), ag_sv(schema), ag_sv(key), {br, 2})) return false; cache_touch(p); return true; }
static std::string cutoff_cc_id() { if (native_mode() == NativeMode::off) return "evaluator-only"; static std::mutex mu; static std::string c_sig, c_hash; auto ev = [](const char *k) { const char *v = getenv(k); return v ? std::string(v) : std::string(); }; std::string cc = ev("COAX_CC").empty() ? "cc" : ev("COAX_CC"), penv = ev("PATH").empty() ? "/usr/bin:/bin" : ev("PATH"), res, sha = "unresolved", mkey; std::error_code ec; struct stat st; std::vector<coax_t_CCR_DevClangStat> devs; uint8_t out[64];
  std::string sig = "cc=" + cc + "\npath=" + ev("PATH") + "\nopt=" + ev("COAX_NATIVE_CHECKS_OPT") + "\nsdk=" + ev("SDKROOT") + "\ndev=" + ev("DEVELOPER_DIR") + "\nmac=" + ev("MACOSX_DEPLOYMENT_TARGET") + "\ncpath=" + ev("CPATH") + "\ncinc=" + ev("C_INCLUDE_PATH") + "\nlib=" + ev("LIBRARY_PATH") + "\nno_elide=" + ev("COAX_NO_TRAP_ELIDE") + "\nmode=" + native_key(); { std::lock_guard<std::mutex> lk(mu); if (!c_hash.empty() && c_sig == sig) return c_hash; }
  if (cc.find('/') != std::string::npos) { auto p = std::filesystem::weakly_canonical(cc, ec); res = ec ? cc : p.string(); } else for (size_t pos = 0, col = 0; pos <= penv.size() && res.empty(); pos = col + 1) { col = penv.find(':', pos); std::string d = penv.substr(pos, col == std::string::npos ? penv.size() - pos : col - pos), c = (d.empty() ? "." : d) + "/" + cc; if (access(c.c_str(), X_OK) == 0) { auto p = std::filesystem::weakly_canonical(c, ec); res = ec ? c : p.string(); } if (col == std::string::npos) break; }
#ifdef __APPLE__
  if (!res.empty() && stat(res.c_str(), &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) mkey = "cc\t" + res + "\t" + std::to_string((long long)st.st_dev) + ":" + std::to_string((long long)st.st_ino) + ":" + std::to_string((long long)st.st_size) + ":" + std::to_string((long long)st.st_mtimespec.tv_sec * 1000000000LL + st.st_mtimespec.tv_nsec) + ":" + std::to_string((long long)st.st_ctimespec.tv_sec * 1000000000LL + st.st_ctimespec.tv_nsec);
  for (const char *dr : {"/Library/Developer/CommandLineTools/usr/bin/clang", "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang"}) if (stat(dr, &st) == 0) devs.push_back({ag_sv(dr), (int64_t)st.st_size, (int64_t)st.st_mtimespec.tv_sec});
#else
  if (!res.empty() && stat(res.c_str(), &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) mkey = "cc\t" + res + "\t" + std::to_string((long long)st.st_dev) + ":" + std::to_string((long long)st.st_ino) + ":" + std::to_string((long long)st.st_size) + ":" + std::to_string((long long)st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec) + ":" + std::to_string((long long)st.st_ctim.tv_sec * 1000000000LL + st.st_ctim.tv_nsec);
#endif
  if (!res.empty() && (mkey.empty() || !serve_find_cutoff(mkey, &sha))) { sha = profile_file_hash(res); if (!mkey.empty() && sha.size() == 64) serve_keep_cutoff(mkey, sha); } if (!CCR_cc_toolchain_hash(ag_sv(sig), ag_sv(res), ag_sv(sha), {devs.data(), (int64_t)devs.size()}, {out, 64})) return ""; std::string h((const char *)out, 64); std::lock_guard<std::mutex> lk(mu); c_sig = std::move(sig); return c_hash = h; }
struct CutoffSrc { std::vector<std::string> tpaths, sums; std::vector<coax_t_AG_Unit> ag; std::vector<coax_t_CCH_GenRegion> gens; std::vector<coax_t_CCH_UnitLex> ulex; std::vector<coax_t_CCR_UnitMeta> meta; std::vector<coax_t_CCR_LoadEdge> loads; std::vector<coax_t_CCR_AliasEdge> aliases; std::vector<coax_string> exports; size_t max_toks = 0, tot_toks = 0; CutoffSrc(const Source *src, const File *f, const std::vector<std::string> *in_sums) {
    const size_t n = src ? src->units.size() : 0; tpaths.resize(n); sums.resize(n); ag.resize(n); ulex.resize(n); meta.resize(n); for (size_t i = 0; i < n; i++) { const SourceUnit &u = *src->units[i]; tpaths[i] = tree_path(u.canonical); uint8_t h[64]; if (u.lexed) { max_toks = std::max(max_toks, u.lexed->tokens.size()); tot_toks += u.lexed->tokens.size(); }
      ulex[i] = {u.lexed != nullptr, ag_sv(u.text), u.lexed ? ag_sv(u.lexed->decoded) : coax_string{}, {u.lexed ? (const coax_t_CCH_RawTok *)u.lexed->tokens.data() : nullptr, u.lexed ? (int64_t)u.lexed->tokens.size() : 0}}; sums[i] = in_sums && i < in_sums->size() ? (*in_sums)[i] : (u.lexed && !u.lexed->token_sum.empty() ? u.lexed->token_sum : (CCH_unit_tokens_sum(ulex[i], {h, 64}) ? std::string((const char *)h, 64) : ""));
      ag[i] = {ag_sv(u.path), ag_sv(u.canonical), ag_sv(tpaths[i]), ag_sv(u.module), u.begin, u.end, u.authority, u.check_unit, f && i < f->unit_boundary.size() && f->unit_boundary[i] != 0, f && i < f->unit_sandbox_strict.size() && f->unit_sandbox_strict[i] != 0, u.script, ag_sv(u.script_name)}; int64_t lo = (int64_t)loads.size(), ao = (int64_t)aliases.size(), eo = (int64_t)exports.size(); for (size_t k = 0; k < u.loads.size(); k++) loads.push_back({u.loads[k], k < u.check_loads.size() && u.check_loads[k]});
      for (const auto &al : u.aliases) aliases.push_back({ag_sv(al.name), al.target}); for (const auto &ex : u.exports) exports.push_back(ag_sv(ex.name)); meta[i] = {ag_sv(u.canonical), ag_sv(tpaths[i]), ag_sv(u.module), ag_sv(u.script_name), ag_sv(sums[i]), lo, (int64_t)u.loads.size(), ao, (int64_t)u.aliases.size(), eo, (int64_t)u.exports.size(), u.claims, u.authority, u.script}; } if (src) for (const auto &g : src->generated) gens.push_back({g.start, g.end, g.directive.offset, ag_sv(g.prefix)}); } };
struct CutoffTable { std::vector<coax_t_CCH_Decl> decls; std::vector<int64_t> nslot, cslots, vep, deps, idxs; std::vector<uint8_t> tstate, thash, ihash, bhash, kpool; coax_t_CCH_Header hdr{}; coax_t_CCH_Table t{}; bool ok = false; bool build(const File *f) { if (!f || !f->src || !f->check_input) return false; CutoffSrc cs(f->src, f, nullptr); auto nodes = file_ag_nodes(f); auto types = file_ag_types(f); auto caps = CCH_count_decls(nodes); size_t d = (size_t)caps.decl_count + 1;
    decls.resize(d); nslot.resize((size_t)nodes.count); cslots.resize((size_t)caps.check_count + 1); tstate.resize((size_t)types.count); thash.resize((size_t)types.count * 64); ihash.resize(d * 64); bhash.resize(d * 64); vep.resize((size_t)nodes.count + (size_t)types.count + d + 8); idxs.resize(cs.max_toks + 16);
    for (size_t m : {4u, 16u}) { kpool.resize(std::max<size_t>((size_t)caps.key_bytes * m, 65536)); deps.resize(std::max<size_t>(d * 16 * m, 65536)); t = {{decls.data(), (int64_t)decls.size()}, {nslot.data(), (int64_t)nslot.size()}, {cslots.data(), (int64_t)cslots.size()}, {tstate.data(), (int64_t)tstate.size()}, {thash.data(), (int64_t)thash.size()}, {ihash.data(), (int64_t)ihash.size()}, {bhash.data(), (int64_t)bhash.size()}, {kpool.data(), (int64_t)kpool.size()}, {vep.data(), (int64_t)vep.size()}, {deps.data(), (int64_t)deps.size()}, {idxs.data(), (int64_t)idxs.size()}, {&hdr, 1}}; if ((ok = CCH_build_table(nodes, types, {cs.ag.data(), (int64_t)cs.ag.size()}, {cs.gens.data(), (int64_t)cs.gens.size()}, {cs.ulex.data(), (int64_t)cs.ulex.size()}, t))) return true; }
    return false; } };
static std::weak_ptr<const CheckInput> g_cutoff_ci; static std::shared_ptr<CutoffTable> g_cutoff_tbl;
static std::shared_ptr<CutoffTable> ensure_cutoff(const File *f) { if (f && f->check_input && g_cutoff_tbl && g_cutoff_ci.lock() == f->check_input && g_cutoff_tbl->ok) return g_cutoff_tbl; auto tb = std::make_shared<CutoffTable>(); tb->build(f); g_cutoff_ci = f ? f->check_input : nullptr; return g_cutoff_tbl = tb; }
static coax_t_CCR_LibOpts cutoff_lib_opts(const EmitOptions &o, const std::string &comp, const std::string &nk) { return {ag_sv(comp), o.run_steps, o.development, o.wrapping, o.profile_identity, o.metal, o.cuda, o.metal_compute, o.quantity_device, o.lock_syscalls, !o.emit_sandbox_dir.empty(), ag_sv(o.sandbox_target), trap_elide_disabled(), ag_sv(nk), g_check_slots, g_traversal_limit}; }
static bool cutoff_lookup_one(const File *f, CutoffTable &tb, const std::string &dir, size_t i, bool done, uint64_t max_steps, uint64_t c_sl, uint64_t c_co, uint64_t c_st, std::string *kout, coax_t_CCR_CheckVerdict *vout, std::vector<int64_t> *ex, std::vector<int64_t> *cm) { std::string comp = compiler_hash(), cc = cutoff_cc_id(), nk = native_key(), raw; uint8_t kb[67]; const EmitOptions &o = g_native_opts;
  coax_t_CCR_CheckKeyOpts ko{ag_sv(comp), ag_sv(cc), ag_sv(nk), o.wrapping, o.development, o.profile_identity, f->library, o.metal, o.cuda, o.metal_compute, o.quantity_device, o.freestanding, o.no_float, o.bpf, f->run_steps, o.run_steps, o.run_steps_given, capacity_near_percent(), g_traversal_limit, max_steps, f->ct_memory ? f->ct_memory->slot_limit : CB_test_slot_limit(), f->ct_memory ? f->ct_memory->container_limit : CB_test_container_limit(), CB_string_live_limit()};
  if (CCR_make_check_key(file_ag_nodes(f), tb.t, (int64_t)i, ko, {(const int32_t *)g_worker_schedule.data(), (int64_t)g_worker_schedule.size()}, {kb, 67}) == 67) kout->assign((const char *)kb, 67); if (done || kout->empty() || !cutoff_read(dir, *kout, "coax.check-verdict.v1", &raw)) return false; std::vector<uint8_t> ub(raw.size() + 16); ex->resize((size_t)tb.hdr.decl_count + 1); cm->resize((size_t)tb.hdr.decl_count + 1);
  return CCR_load_check_verdict(ag_sv(raw), ag_sv(*kout), tb.t, check_cache_disabled(), !g_evidence.path.empty(), native_mode() == NativeMode::compare, f->ct_memory != nullptr, c_sl, ko.slot_lim, c_co, ko.cont_lim, c_st, ko.str_lim, ko.near_pct, {ub.data(), (int64_t)ub.size()}, {ex->data(), (int64_t)ex->size()}, {cm->data(), (int64_t)cm->size()}, {vout, 1}); }
static void cutoff_snapshot_file(const File *f) { if (!check_cache_disabled() && f && f->src) { g_cutoff_ci.reset(); ensure_cutoff(f); } }
static void cutoff_prefill_checks(File *f, uint64_t max_steps, const std::vector<bool> &sel, std::vector<PassedCheck> *pout, std::vector<std::string> *kout) { const size_t n = (size_t)f->checks.count; kout->assign(n, ""); if (pout->size() != n) pout->assign(n, PassedCheck{}); std::string dir = library_cache_dir(); auto tb = (!check_cache_disabled() && g_evidence.path.empty() && native_mode() != NativeMode::compare && n && !dir.empty()) ? ensure_cutoff(f) : nullptr; if (!tb || !tb->ok) return;
  std::unordered_set<const ProcDecl *> ps(f->procs.begin(), f->procs.end()); coax_t_CCR_CheckVerdict rec{}; std::vector<int64_t> ex, cm; for (size_t i = 0; i < n; i++) if ((i >= sel.size() || sel[i]) && cutoff_lookup_one(f, *tb, dir, i, (*pout)[i].passed, max_steps, f->ct_memory ? f->ct_memory->slots : 0, f->ct_memory ? f->ct_memory->containers : 0, f->ct_memory ? f->ct_memory->string_bytes : 0, &(*kout)[i], &rec, &ex, &cm)) {
    if (f->ct_memory) { auto &m = *f->ct_memory; m.peak_slots = std::max(m.peak_slots, m.slots + rec.delta_slots); m.peak_containers = std::max(m.peak_containers, m.containers + rec.delta_containers); m.string_peak_bytes = std::max(m.string_peak_bytes, m.string_bytes + rec.delta_strings); } auto &pc = (*pout)[i]; pc.passed = pc.reused = true; pc.native = rec.was_native; pc.cases = rec.cases; pc.steps = rec.steps; pc.budget = rec.budget; pc.seconds = 0; g_check_reuse.reused++;
    for (int64_t k = 0; k < rec.exec_count; k++) if (auto *p = (const ProcDecl *)file_ag_object(f, ex[(size_t)k]); ps.count(p)) pc.executed.push_back(p); for (int64_t k = 0; k < rec.commit_count; k++) if (auto *p = (const ProcDecl *)file_ag_object(f, cm[(size_t)k]); ps.count(p)) pc.committed.push_back(p); } }
static void cutoff_parallel_lookup(File *f, uint64_t max_steps, uint64_t ssl, uint64_t sco, uint64_t sst, uint64_t magic, size_t rfields, std::vector<bool> *prefilled, std::vector<std::vector<uint64_t>> *reports, std::vector<std::string> *kout) { const size_t n = (size_t)f->checks.count; kout->assign(n, ""); std::string dir = library_cache_dir(); auto tb = (!check_cache_disabled() && g_evidence.path.empty() && native_mode() != NativeMode::compare && n && !dir.empty()) ? ensure_cutoff(f) : nullptr; if (!tb || !tb->ok) return;
  coax_t_CCR_CheckVerdict r{}; std::vector<int64_t> ex, cm; for (size_t i = 0; i < n; i++) if (cutoff_lookup_one(f, *tb, dir, i, (*prefilled)[i], max_steps, ssl, sco, sst, &(*kout)[i], &r, &ex, &cm)) {
    std::vector<uint64_t> rep(rfields + (size_t)(r.exec_count + r.commit_count), 0); rep[0] = magic; rep[1] = 1; rep[2] = r.steps; rep[3] = r.cases; rep[4] = r.budget; rep[6] = ssl + r.delta_slots; rep[7] = sco + r.delta_containers; rep[8] = sst + r.delta_strings; rep[9] = ssl; rep[10] = sco; rep[11] = sst; rep[15] = (uint64_t)r.exec_count; rep[16] = (uint64_t)r.commit_count; for (int64_t k = 0; k < r.exec_count; k++) rep[rfields + (size_t)k] = (uint64_t)(uintptr_t)file_ag_object(f, ex[(size_t)k]);
    for (int64_t k = 0; k < r.commit_count; k++) rep[rfields + (size_t)(r.exec_count + k)] = (uint64_t)(uintptr_t)file_ag_object(f, cm[(size_t)k]); (*reports)[i] = std::move(rep); (*prefilled)[i] = true; g_check_reuse.reused++; } }
static void cutoff_save_check_verdict(const File *f, const std::string &key, uint64_t cases, uint64_t steps, uint64_t budget, bool was_native, uint64_t dsl, uint64_t dco, uint64_t dst, const std::vector<const ProcDecl *> &ex, const std::vector<const ProcDecl *> &cm) { std::string dir = library_cache_dir(); auto tb = (!check_cache_disabled() && !key.empty() && !dir.empty() && g_evidence.path.empty() && native_mode() != NativeMode::compare) ? ensure_cutoff(f) : nullptr; if (!tb || !tb->ok) return;
  std::vector<int64_t> eids, cids, sc(ex.size() + cm.size() + 4); std::vector<uint8_t> bs(tb->kpool.size() * 4 + 4096), ob(tb->kpool.size() * 4 + 4352); for (const ProcDecl *p : ex) if (p) { if (p->ck_id <= 0) return; eids.push_back(p->ck_id); } for (const ProcDecl *p : cm) if (p) { if (p->ck_id <= 0) return; cids.push_back(p->ck_id); }
  if (int64_t n = CCR_sign_check_verdict(ag_sv(key), tb->t, {cases, steps, budget, was_native, dsl, dco, dst, 0, 0}, {eids.data(), (int64_t)eids.size()}, {cids.data(), (int64_t)cids.size()}, capacity_near_percent(), {sc.data(), (int64_t)sc.size()}, {bs.data(), (int64_t)bs.size()}, {ob.data(), (int64_t)ob.size()}); n > 0) cache_record(dir, key, std::string((const char *)ob.data(), (size_t)n)); }
static void cutoff_record_standalone_unit(const File *f, const EmitOptions &opts, bool run) { std::string dir = library_cache_dir(), comp = compiler_hash(), nk = native_key(); if (check_cache_disabled() || !f || !f->src || f->src->units.empty() || !f->src->generated.empty() || dir.empty() || comp.empty()) return; auto tb = ensure_cutoff(f); CutoffSrc cs(f->src, f, nullptr); auto cl = library_closure(f->src, 0); if (!tb->ok) return;
  size_t d = (size_t)tb->hdr.decl_count + 4, u = cs.meta.size() + 4; std::vector<int64_t> sb(d * 2), uo(u), lens(2, 0); std::vector<uint8_t> er(d), su(u), rp(u * 512 + 4096), ob(d * 256 + tb->kpool.size() * 4 + 4096), rb(std::max<size_t>(1 << 20, d * 512 + cs.tot_toks * 32)), udk(67), urk(67), udr(ob.size() + 256), urr(rb.size() + 256); std::vector<coax_t_CCR_Span> ur(u), id(cs.tot_toks + 16);
  uint32_t ff = (f->has_transactions ? 1u : 0u) | (f->has_contracts ? 2u : 0u) | (f->has_verification_contracts ? 4u : 0u) | ((opts.lock_syscalls || !opts.emit_sandbox_dir.empty() || f->has_sandbox_strict) ? 8u : 0u) | (f->has_prove ? 16u : 0u);
  if (!CCR_build_unit_manifests(file_ag_nodes(f), file_ag_types(f), {cs.ag.data(), (int64_t)cs.ag.size()}, {cs.gens.data(), (int64_t)cs.gens.size()}, {cs.ulex.data(), (int64_t)cs.ulex.size()}, tb->t, {cs.meta.data(), (int64_t)cs.meta.size()}, {cs.loads.data(), (int64_t)cs.loads.size()}, {cs.aliases.data(), (int64_t)cs.aliases.size()}, {cs.exports.data(), (int64_t)cs.exports.size()}, {cl.data(), (int64_t)cl.size()}, cutoff_lib_opts(opts, comp, nk), run, ff, {{sb.data(), (int64_t)sb.size()}, {uo.data(), (int64_t)uo.size()}, {er.data(), (int64_t)er.size()}, {su.data(), (int64_t)su.size()}, {ur.data(), (int64_t)ur.size()}, {id.data(), (int64_t)id.size()}, {rp.data(), (int64_t)rp.size()}, {ob.data(), (int64_t)ob.size()}, {rb.data(), (int64_t)rb.size()}}, {udk.data(), 67}, {udr.data(), (int64_t)udr.size()}, {urk.data(), 67}, {urr.data(), (int64_t)urr.size()}, {lens.data(), 2})) return;
  if (lens[0] > 0) cache_record(dir, std::string((const char *)udk.data(), 67), std::string((const char *)udr.data(), (size_t)lens[0])); if (lens[1] > 0) cache_record(dir, std::string((const char *)urk.data(), 67), std::string((const char *)urr.data(), (size_t)lens[1])); }
static bool cutoff_try_library_reads(const Source *src, int32_t at, const EmitOptions &opts, const std::string &comp, bool run, const std::string &dir, const std::vector<std::string> &sums, const std::vector<int32_t> &cl, const std::string &exact_lib_key, const std::map<std::string, bool> &verdicts) { if (dir.empty() || comp.empty() || cl.size() < 2 || check_cache_disabled()) return false; CutoffSrc cs(src, nullptr, &sums); std::string nk = native_key(), ur_raw; auto lo = cutoff_lib_opts(opts, comp, nk); uint8_t urkb[67], nudk[67];
  if (CCR_make_unit_reads_key({cs.meta.data(), (int64_t)cs.meta.size()}, {cs.loads.data(), (int64_t)cs.loads.size()}, {cs.aliases.data(), (int64_t)cs.aliases.size()}, {cs.exports.data(), (int64_t)cs.exports.size()}, at, lo, run, {cl.data(), (int64_t)cl.size()}, {urkb, 67}) != 67 || !cutoff_read(dir, std::string((const char *)urkb, 67), "coax.unit-reads.v1", &ur_raw)) return false;
  std::vector<std::string> dkeys(cl.size()), draws(cl.size()); std::vector<coax_t_CCR_DepInput> deps; size_t D = 0, U = ur_raw.size();
  for (size_t i = 0; i < cl.size(); i++) if (cl[i] != at) { int32_t u = cl[i]; auto vit = verdicts.find(src->units[(size_t)u]->canonical + (run ? "\nrun" : "")); bool vp = vit != verdicts.end() && vit->second; auto dc = library_closure(src, u); uint8_t dk[67]; if (CCR_make_unit_decls_key({cs.meta.data(), (int64_t)cs.meta.size()}, u, lo, {dc.data(), (int64_t)dc.size()}, {dk, 67}) == 67) dkeys[i].assign((const char *)dk, 67); if (vp && !dkeys[i].empty()) cutoff_read(dir, dkeys[i], "coax.unit-decls.v1", &draws[i]); D += draws[i].size(); deps.push_back({u, vp, ag_sv(dkeys[i]), ag_sv(draws[i])}); }
  std::vector<uint8_t> up(U + D + 1024), ob(U + 512), nudr(U + 1024); std::vector<coax_t_CCR_ParsedUnit> ru(U / 64 + 16); std::vector<coax_t_CCR_Span> sp(U / 6 + 16); std::vector<coax_t_CCR_ParsedBind> eb(U / 12 + 16); std::vector<coax_t_CCR_ParsedRead> rd(U / 64 + 16); std::vector<coax_t_CCR_ParsedDecl> od(U / 128 + 16), dd(D / 128 + 16); int64_t nlen = 0;
  if (!CCR_admit_unit_reads({cs.meta.data(), (int64_t)cs.meta.size()}, at, lo, check_cache_disabled(), {cl.data(), (int64_t)cl.size()}, {(const char *)urkb, 67}, ag_sv(ur_raw), {deps.data(), (int64_t)deps.size()}, {{up.data(), (int64_t)up.size()}, {ru.data(), (int64_t)ru.size()}, {sp.data(), (int64_t)sp.size()}, {eb.data(), (int64_t)eb.size()}, {rd.data(), (int64_t)rd.size()}, {od.data(), (int64_t)od.size()}, {dd.data(), (int64_t)dd.size()}, {ob.data(), (int64_t)ob.size()}}, {nudk, 67}, {nudr.data(), (int64_t)nudr.size()}, {&nlen, 1})) return false;
  if (nlen > 0) cache_record(dir, std::string((const char *)nudk, 67), std::string((const char *)nudr.data(), (size_t)nlen)); if (!exact_lib_key.empty()) cache_record(dir, exact_lib_key, "checks\n"); return true; }
static std::string cutoff_prove_verdict_key(const File *f, const ProcDecl *p, const EmitOptions &opts) { if (check_cache_disabled() || !f || !p || !f->src || p->ck_id <= 0) return ""; if (compiler_hash().empty()) compiler_hash_start(); auto tb = ensure_cutoff(f); uint8_t kb[68]; std::string comp = compiler_hash(); return tb->ok && CCH_prove_verdict_key(file_ag_nodes(f), file_ag_types(f), tb->t, p->ck_id, ag_sv(comp), opts.prove_steps, opts.wrapping, {kb, 68}) == 68 ? std::string((const char *)kb, 68) : ""; }
static bool cutoff_lookup_prove_verdict(const std::string &key, uint32_t *obls, uint64_t *steps) { std::string raw; uint64_t out[2] = {0, 0}; if (!cutoff_read(library_cache_dir(), key, "coax.prove-verdict.v1", &raw) || !CCR_load_prove_verdict(ag_sv(raw), ag_sv(key), {out, 2})) return false; if (obls) *obls = (uint32_t)out[0]; if (steps) *steps = out[1]; return true; }
static void cutoff_save_prove_verdict(const std::string &key, uint32_t obls, uint64_t steps) { uint8_t buf[256]; int64_t n = !check_cache_disabled() && !key.empty() ? CCR_sign_prove_verdict(ag_sv(key), obls, steps, {buf, 256}) : 0; if (n > 0) cache_record(library_cache_dir(), key, std::string((const char *)buf, (size_t)n)); }
#else
static void cutoff_snapshot_file(const File *) {} static void cutoff_record_standalone_unit(const File *, const EmitOptions &, bool) {} static void cutoff_save_prove_verdict(const std::string &, uint32_t, uint64_t) {}
static void cutoff_prefill_checks(File *f, uint64_t, const std::vector<bool> &, std::vector<PassedCheck> *p, std::vector<std::string> *k) { k->assign((size_t)f->checks.count, ""); if (p->size() != (size_t)f->checks.count) p->assign((size_t)f->checks.count, PassedCheck{}); }
static void cutoff_parallel_lookup(File *f, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, size_t, std::vector<bool> *, std::vector<std::vector<uint64_t>> *, std::vector<std::string> *k) { k->assign((size_t)f->checks.count, ""); }
static void cutoff_save_check_verdict(const File *, const std::string &, uint64_t, uint64_t, uint64_t, bool, uint64_t, uint64_t, uint64_t, const std::vector<const ProcDecl *> &, const std::vector<const ProcDecl *> &) {}
static bool cutoff_try_library_reads(const Source *, int32_t, const EmitOptions &, const std::string &, bool, const std::string &, const std::vector<std::string> &, const std::vector<int32_t> &, const std::string &, const std::map<std::string, bool> &) { return false; }
static std::string cutoff_prove_verdict_key(const File *, const ProcDecl *, const EmitOptions &) { return ""; } static bool cutoff_lookup_prove_verdict(const std::string &, uint32_t *, uint64_t *) { return false; }
#endif
}  // namespace coax
namespace coax {

bool prove_admit(File *file, const EmitOptions &opts, const std::string &only_proc,
                 bool verbose_report, bool json_report) {
  if (!file) return true;
  const bool any_target = file->has_prove || !only_proc.empty() || verbose_report || json_report;
  if (!any_target) return true;

#ifdef COAX_BOOTSTRAP_IMPORTER
  (void)opts;
  for (const ProcDecl *p : file->procs) {
    if (p && p->prove) {
      error_at(file->src, p->prove_loc.line ? p->prove_loc : p->loc, "E0937",
               "#prove symbolic verification requires the final compiler, not build-only stage0");
      return false;
    }
  }
  return true;
#else
  const int64_t n_nodes = file_ag_node_count(file);
  if (n_nodes <= 0) return true;

  std::vector<int64_t> scc_rep((size_t)n_nodes, 0);
  if (file->trap_elide) {
    for (const auto &[proc_ptr, rep_ptr] : file->trap_elide->scc_rep) {
      if (proc_ptr && rep_ptr && proc_ptr->ck_id > 0 && (size_t)proc_ptr->ck_id < scc_rep.size())
        scc_rep[(size_t)proc_ptr->ck_id] = rep_ptr->ck_id;
    }
  }
  std::vector<coax_t_PVA_Dag> dag_ws(1);
  std::vector<coax_t_PVA_VcgCtx> ctx_ws(1);
  std::vector<coax_t_PVA_PrepWork> pw_ws(1);
  std::vector<coax_t_PVA_Cone> cone_a_ws(1);
  std::vector<coax_t_PVA_Cone> cone_b_ws(1);
  std::vector<coax_t_PVA_ModelData> mdl_ws(1);
  std::vector<coax_t_PVA_SsaState> state_pool(1024);
  std::vector<coax_t_PVA_ReturnEdge> ret_pool(512);
  std::vector<uint8_t> node_flags((size_t)n_nodes, 0);
  std::vector<uint8_t> text_buf(262144, 0);

  bool all_ok = true;
  std::unordered_set<const ProcDecl *> failed_origins;
  std::vector<std::string> rnames;
  rnames.reserve((size_t)file->procs.count);
  std::vector<coax_t_PVA_ReportItem> reports;

  for (const ProcDecl *p : file->procs) {
    if (!p || p->generic || p->foreign || !p->body || p->ck_id <= 0) continue;
    const std::string pname = to_std(p->name);
    const bool matches_only = !only_proc.empty() && pname.find(only_proc) != std::string::npos;
    if (!only_proc.empty()) {
      if (!matches_only) continue;
      if (!p->prove && !verbose_report && !json_report) continue;
    } else if (!p->prove) {
      continue;
    }
    if (p->origin && failed_origins.count(p->origin)) continue;

    uint32_t obls = 0;
    uint64_t steps = 0;
    bool cached = false;
    bool ok = false;
    const std::string cache_key = cutoff_prove_verdict_key(file, p, opts);
    if (!cache_key.empty() && cutoff_lookup_prove_verdict(cache_key, &obls, &steps)) {
      cached = true;
      ok = true;
      PVA_mark_proc_traps_proved(file_ag_nodes(file), p->ck_id,
                                 {node_flags.data(), (int64_t)node_flags.size()});
    } else {
      const coax_t_PVA_ProveProcOut out = PVA_prove_proc(
          file_ag_nodes(file), file_ag_types(file),
          {scc_rep.data(), (int64_t)scc_rep.size()},
          p->ck_id, opts.wrapping, opts.prove_steps,
          {dag_ws.data(), 1}, {ctx_ws.data(), 1}, {pw_ws.data(), 1},
          {cone_a_ws.data(), 1}, {cone_b_ws.data(), 1}, {mdl_ws.data(), 1},
          {state_pool.data(), (int64_t)state_pool.size()},
          {ret_pool.data(), (int64_t)ret_pool.size()},
          {node_flags.data(), (int64_t)node_flags.size()},
          {text_buf.data(), (int64_t)text_buf.size()});
      ok = (bool)out.ok;
      obls = out.obligations;
      steps = out.steps;
      if (ok && !cache_key.empty()) {
        cutoff_save_prove_verdict(cache_key, obls, steps);
      } else if (!ok && out.has_diag) {
        const auto &d = out.diag;
        const std::string code(d.code.data ? d.code.data : "", (size_t)d.code.count);
        const std::string msg(d.message.data ? d.message.data : "", (size_t)d.message.count);
        const std::string fix(d.fix.data ? d.fix.data : "", (size_t)d.fix.count);
        error_at(file->src, Loc{(int32_t)d.loc.line, (int32_t)d.loc.column, (int32_t)d.loc.offset},
                 code.c_str(), msg, fix);
      }
    }
    if (!ok) {
      all_ok = false;
      if (p->origin) failed_origins.insert(p->origin);
    }
    if (verbose_report || json_report) {
      rnames.push_back(pname);
      const std::string &rn = rnames.back();
      coax_t_PVA_ReportItem ri{};
      ri.name = {rn.data(), (int64_t)rn.size()};
      ri.ok = ok;
      ri.cached = cached;
      ri.obligations = obls;
      ri.steps = steps;
      reports.push_back(ri);
    }
  }

  if (file->trap_elide) {
    sync_ag_trap_node_flags(file, node_flags, file->trap_elide.get());
  }

  if (!only_proc.empty() && reports.empty() && (verbose_report || json_report)) {
    fprintf(stderr, "coax: no procedure matching '%s'\n", only_proc.c_str());
    return false;
  }

  if (json_report && !g_diagnostics_json) {
    std::vector<uint8_t> rbuf(std::max<size_t>(4096, reports.size() * 256 + 256), 0);
    const int64_t n = PVA_format_prove_report(all_ok, true,
                                              {reports.data(), (int64_t)reports.size()},
                                              {rbuf.data(), (int64_t)rbuf.size()});
    if (n > 0) fwrite(rbuf.data(), 1, (size_t)n, stdout);
  } else if (verbose_report && all_ok && !g_json_errors) {
    std::vector<uint8_t> rbuf(std::max<size_t>(4096, reports.size() * 256 + 256), 0);
    const int64_t n = PVA_format_prove_report(all_ok, false,
                                              {reports.data(), (int64_t)reports.size()},
                                              {rbuf.data(), (int64_t)rbuf.size()});
    if (n > 0) fwrite(rbuf.data(), 1, (size_t)n, stdout);
  }
  return all_ok;
#endif
}

}  // namespace coax
namespace coax {
#ifdef COAX_BOOTSTRAP_IMPORTER
bool proc_has_hole(const ProcDecl *) { return false; }
bool type_is_linear(Type) { return false; }
bool type_has_struct_invariant(Type) { return false; }
bool proc_checks_view_param_invariants(const ProcDecl *, int32_t) { return false; }
bool lease_admit(const File *) { return true; }
bool linear_admit(const File *, bool) { return true; }
bool contract_admit(File *, const EmitOptions &) { return true; }
bool ref_of_admit(File *, const EmitOptions &) { return true; }
bool goals_admit_or_report(const Source *, const File *, const EmitOptions &, bool, std::string *) { return true; }
#else
static void emit_ag_diags(const Source *src, const zvec<coax_t_AG_Diag> &diags, int64_t n) {
  for (int64_t i = 0; i < n; i++) {
    const auto &d = diags[(size_t)i];
    error_at(src, {(int32_t)d.loc.line, (int32_t)d.loc.column, (int32_t)d.loc.offset},
             checked_text(d.code).c_str(), checked_text(d.message), checked_text(d.fix));
  }
}
bool proc_has_hole(const ProcDecl *p) { const File *f = ag_active_file(); return p && p->ck_id > 0 && f && GLP_proc_has_hole(file_ag_nodes(f), p->ck_id); }
bool type_is_linear(Type t) { const File *f = ag_active_file(); return t && f && LNP_type_is_linear(file_ag_nodes(f), file_ag_types(f), t->ck_id); }
bool type_has_struct_invariant(Type t) { const File *f = ag_active_file(); return t && f && CTP_type_has_struct_invariant(file_ag_nodes(f), file_ag_types(f), t->ck_id); }
bool proc_checks_view_param_invariants(const ProcDecl *p, int32_t idx) { const File *f = ag_active_file(); return p && p->ck_id > 0 && f && CTP_proc_checks_view_param_invariants(file_ag_nodes(f), file_ag_types(f), p->ck_id, idx); }
bool lease_admit(const File *file) {
  if (!file || !file->check_input) return true;
  const auto nodes = file_ag_nodes(file); const auto types = file_ag_types(file);
  std::vector<coax_t_LSP_GenRegion> gen;
  if (file->src) for (const auto &r : file->src->generated) gen.push_back({r.start, r.end, r.directive.line});
  size_t pc = std::max<size_t>((size_t)file->procs.count + (size_t)file->checks.count + 16, 64), sc = pc * 16, ec = 256, snc = 1024, dc = 64, bc = 16384;
  zvec<int64_t> proc_map((size_t)nodes.count);
  for (;; pc *= 2, sc *= 2, ec *= 2, snc *= 2, dc *= 2, bc *= 2) {
    zvec<int64_t> pids(pc); zvec<coax_t_LSP_ProcSummary> sums(pc); zvec<coax_t_LSP_SymEntry> sym(sc);
    zvec<coax_t_LSP_VarSlot> env(ec), snap(snc); zvec<coax_t_AG_Diag> diags(dc); zvec<uint8_t> bytes(bc);
    const auto r = LSP_admit(nodes, types, {gen.data(), (int64_t)gen.size()}, {pids.data(), (int64_t)pc}, {proc_map.data(), nodes.count},
                             {sums.data(), (int64_t)pc}, {sym.data(), (int64_t)sc}, {env.data(), (int64_t)ec}, {snap.data(), (int64_t)snc},
                             {diags.data(), (int64_t)dc}, {bytes.data(), (int64_t)bc});
    if (!r.capacity_exceeded) { emit_ag_diags(file->src, diags, r.diag_count); return r.ok; }
  }
}
bool linear_admit(const File *file, bool goals_mode) {
  if (!file || !file->check_input) return true;
  for (size_t dc = 64, bc = 16384;; dc *= 2, bc *= 2) {
    zvec<coax_t_AG_Diag> diags(dc); zvec<uint8_t> bytes(bc);
    const auto r = LNP_admit(file_ag_nodes(file), file_ag_types(file), file->has_linear, goals_mode, {diags.data(), (int64_t)dc}, {bytes.data(), (int64_t)bc});
    if (!r.capacity_exceeded) { emit_ag_diags(file->src, diags, r.diag_count); return r.ok; }
  }
}
bool contract_admit(File *file, const EmitOptions &opts) {
  if (!file || !file->check_input || !file->has_contracts) return true;
  const coax_t_CTP_Opts copts{opts.metal, opts.cuda, opts.metal_compute, opts.quantity_device, opts.wrapping};
  for (size_t dc = 64, bc = 16384, wc = 256;; dc *= 2, bc *= 2, wc *= 2) {
    zvec<coax_t_AG_Diag> diags(dc); zvec<uint8_t> bytes(bc); zvec<coax_t_CTP_OldWrite> ow(wc);
    const auto r = CTP_admit(file_ag_nodes_mut(file), file_ag_types(file), file->has_contracts, copts, {diags.data(), (int64_t)dc}, {bytes.data(), (int64_t)bc}, {ow.data(), (int64_t)wc});
    if (!r.capacity_exceeded) {
      for (int64_t i = 0; i < r.old_write_count; i++)
        if (void *o = file_ag_object(file, ow[(size_t)i].node_id)) {
          if (ow[(size_t)i].is_proc_count) ((ProcDecl *)o)->old_count = (int32_t)ow[(size_t)i].value;
          else ((Expr *)o)->old_index = (int32_t)ow[(size_t)i].value;
        }
      emit_ag_diags(file->src, diags, r.diag_count);
      return r.ok;
    }
  }
}
bool ref_of_admit(File *file, const EmitOptions &opts) {
  if (!file || !file->check_input || !file->has_ref_of) return true;
  for (size_t dc = 64, bc = 16384;; dc *= 2, bc *= 2) {
    zvec<coax_t_AG_Diag> diags(dc); zvec<uint8_t> bytes(bc);
    const auto r = ROP_admit(file_ag_nodes(file), file_ag_types(file), file->has_ref_of, opts.cuda || opts.metal_compute, opts.optimization, {diags.data(), (int64_t)dc}, {bytes.data(), (int64_t)bc});
    if (!r.capacity_exceeded) { emit_ag_diags(file->src, diags, r.diag_count); return r.ok; }
  }
}
bool goals_admit_or_report(const Source *src, const File *file, const EmitOptions &opts, bool json_mode, std::string *out_report) {
  if (!file || !file->check_input || (!file->has_holes && !opts.goals)) return true;
  std::vector<coax_t_GLP_UnitSpan> units; std::vector<coax_t_GLP_GenRegion> gen;
  if (src) {
    for (const auto &u : src->units) units.push_back({{u->path.data(), (int64_t)u->path.size()}, u->begin, u->end, u->first_line});
    for (const auto &g : src->generated) gen.push_back({g.start, g.end, {g.directive.line, g.directive.col, g.directive.offset}});
  }
  const coax_string spath = src ? coax_string{src->path.data(), (int64_t)src->path.size()} : coax_string{nullptr, 0};
  const coax_t_GLP_Opts gopts{file->has_holes, opts.goals, json_mode, out_report != nullptr};
  for (size_t gc = 64, vc = 512, sc = 1024, dc = 64, bc = 32768, rc = 16384;; gc *= 2, vc *= 2, sc *= 2, dc *= 2, bc *= 2, rc *= 2) {
    zvec<coax_t_GLP_Goal> gb(gc); zvec<coax_t_GLP_ScopeVar> gv(vc); zvec<coax_t_GLP_Span> gs(sc);
    zvec<coax_t_AG_Diag> diags(dc); zvec<uint8_t> bytes(bc), rep(out_report ? rc : 1);
    const auto r = GLP_admit_or_report(file_ag_nodes(file), file_ag_types(file), spath, {units.data(), (int64_t)units.size()}, {gen.data(), (int64_t)gen.size()}, gopts,
                                       {gb.data(), (int64_t)gc}, {gv.data(), (int64_t)vc}, {gs.data(), (int64_t)sc}, {diags.data(), (int64_t)dc}, {bytes.data(), (int64_t)bc}, {rep.data(), (int64_t)rep.size()});
    if (!r.capacity_exceeded) {
      emit_ag_diags(src, diags, r.diag_count);
      if (out_report && r.ok) out_report->assign((const char *)rep.data(), (size_t)r.report_len);
      return r.ok;
    }
  }
}
#endif

uint64_t g_shrink_steps = 256;
bool g_no_shrink = false;
std::vector<int> g_worker_schedule;
int g_eval_worker_count = 1;
bool g_eval_reverse_workers = false;
static std::string g_prove_only;
static bool g_prove_verbose = false;
static bool g_prove_json = false;

// Checks unit `at` on its own in a child process: true when it checks (and,
// with run, when its checks pass).
static bool run_compilation_checks(File *file) {
  // Constant evaluation already finished under its smaller limits. Checks
  // have the same published storage budget here as in `coax test`; keep the
  // original limits for every later compiler phase, including failed checks.
  auto &memory = *file->ct_memory;
  struct RestoreLimits {
    CtMemory &memory;
    uint64_t slots, containers;
    ~RestoreLimits() { memory.slot_limit = slots; memory.container_limit = containers; memory.reset_peaks(); }
  } restore{memory, memory.slot_limit, memory.container_limit};
  memory.slot_limit = g_check_slots ? g_check_slots : CB_test_slot_limit();
  memory.container_limit = CB_test_container_limit();
  memory.reset_peaks();
  g_timings.check_phase = "authority";
  // In a standalone library-check child (when COAX_NATIVE_CHECKS is unset),
  // probe the unit's checks in the evaluator first. Compiling + linking + OS-verifying
  // a native binary costs ~350-1000 ms (and serializes across concurrent children),
  // whereas the evaluator runs ~100M steps/s fully parallel in-process. So normal
  // checks finish in-process up to a 25M-step aggregate cap (~150 ms max), while
  // checks declaring explicit #steps > TEST_STEPS probe only 2M steps (~12 ms)
  // before escalating cleanly to native_run.
  if (g_in_library_child && native_mode() == NativeMode::on && native_least() > 0 && g_evidence.path.empty() && file->checks.count > 0) {
    const size_t n = (size_t)file->checks.count;
    std::vector<PassedCheck> passed(n);
    std::vector<std::string> cache_keys;
    cutoff_prefill_checks(file, TEST_STEPS, std::vector<bool>(n, true), &passed, &cache_keys);
    std::unordered_set<const ProcDecl *> proc_set(file->procs.begin(), file->procs.end());
    uint64_t budget_left = 25000000;
    bool escalated = false;
    for (size_t i = 0; i < n; i++) {
      if (passed[i].passed) continue;
      CheckDecl *c = file->checks[(int32_t)i];
      const uint64_t true_limit = c->steps ? c->steps : TEST_STEPS;
      const uint64_t per_cap = true_limit > TEST_STEPS ? (uint64_t)2000000 : true_limit;
      const uint64_t probe_limit = std::min<uint64_t>(per_cap, budget_left);
      if (probe_limit == 0) { escalated = true; break; }
      const auto slots0 = memory.slots, cont0 = memory.containers, str0 = memory.string_bytes;
      const size_t frozen0 = file->frozen_values.size();
      const int64_t pend0 = defaults_pending(file);
      memory.reset_peaks();
      CheckOutcome r = run_check(file, c, probe_limit, false);
      budget_left = r.steps >= budget_left ? 0 : budget_left - r.steps;
      if (r.passed) {
        passed[i].passed = true;
        passed[i].steps = r.steps;
        passed[i].cases = r.cases;
        passed[i].budget = true_limit;
        for (const ProcDecl *p : r.executed) if (proc_set.count(p)) passed[i].executed.push_back(p);
        for (const ProcDecl *p : r.committed) if (proc_set.count(p)) passed[i].committed.push_back(p);
        if (i < cache_keys.size() && !cache_keys[i].empty() && memory.slots == slots0 && memory.containers == cont0 &&
            memory.string_bytes == str0 && file->frozen_values.size() == frozen0 && defaults_pending(file) == pend0 && r.near.empty()) {
          const uint64_t d_sl = memory.peak_slots > slots0 ? memory.peak_slots - slots0 : 0;
          const uint64_t d_co = memory.peak_containers > cont0 ? memory.peak_containers - cont0 : 0;
          const uint64_t d_st = memory.string_peak_bytes > str0 ? memory.string_peak_bytes - str0 : 0;
          cutoff_save_check_verdict(file, cache_keys[i], r.cases, r.steps, true_limit, false, d_sl, d_co, d_st, passed[i].executed, passed[i].committed);
        }
        continue;
      }
      if (r.over_budget && probe_limit < true_limit) { escalated = true; break; }
      return false;
    }
    if (escalated) {
      std::vector<bool> want(n, false);
      for (size_t i = 0; i < n; i++) want[i] = !passed[i].passed;
      native_run(file, want, TEST_STEPS, n >= native_least());
      for (size_t i = 0; i < n; i++) {
        if (passed[i].passed || !native_passed(file, i)) continue;
        const NativeResult &nr = g_native.results[i];
        passed[i].passed = passed[i].native = true;
        passed[i].cases = nr.cases;
        passed[i].seconds = nr.seconds;
        for (const ProcDecl *p : nr.executed) if (proc_set.count(p)) passed[i].executed.push_back(p);
        for (const ProcDecl *p : nr.committed) if (proc_set.count(p)) passed[i].committed.push_back(p);
        if (i < cache_keys.size() && !cache_keys[i].empty() && (i >= g_native.near_wall.size() || !g_native.near_wall[i])) {
          cutoff_save_check_verdict(file, cache_keys[i], nr.cases, 0, 0, true, 0, 0, 0, passed[i].executed, passed[i].committed);
        }
      }
    }
    return run_all_checks(file, TEST_STEPS, false, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, false, &passed,
                          nullptr, nullptr, cache_keys.empty() ? nullptr : &cache_keys, n >= native_least());
  }
  // Each check's time in the last parallel run, beside the check cache
  // ("seconds<TAB>name" lines), so the next run starts the slowest first.
  std::map<std::string, double> times;
  const std::string sha = debug_source_hash("coax.check-times.v2\n" + tree_path(file->src->units[0]->canonical));
  const std::string dir = library_cache_dir(), path = sha.empty() || dir.empty() ? "" : dir + "/" + sha;
  std::string text;
  if (!path.empty() && read_record(path, &text))
    for (size_t at = 0; at < text.size();) {
      size_t tab = text.find('\t', at), end = text.find('\n', at);
      if (end == std::string::npos) break;
      if (tab != std::string::npos && tab < end) times[text.substr(tab + 1, end - tab - 1)] = strtod(text.c_str() + at, nullptr);
      at = end + 1;
    }
  std::vector<PassedCheck> passed;
  const bool parallel = parallel_checks(file, TEST_STEPS, &passed, &times);
  if (!parallel) passed.clear();
  // Native checks for a sequential run (native_run.cpp): those parallel_checks
  // ran, or all of them when it ran none.
  std::vector<std::string> seq_cache_keys;
  bool seq_native_shrunk = false;
  if (!parallel && g_evidence.path.empty()) {
    const size_t n = (size_t)file->checks.count;
    if (!check_cache_disabled() && native_mode() != NativeMode::compare && n > 0) {
      cutoff_prefill_checks(file, TEST_STEPS, std::vector<bool>(n, true), &passed, &seq_cache_keys);
    }
    size_t want_count = 0;
    std::vector<bool> want(n, false);
    for (size_t i = 0; i < n; i++) {
      want[i] = passed.empty() || !passed[i].passed;
      if (want[i]) want_count++;
    }
    if (g_check_reuse.on) g_check_reuse.ran += want_count;
    seq_native_shrunk = native_mode() == NativeMode::on && native_least() > 0 && n >= native_least() && want_count > 0 && want_count < native_least();
    if (native_mode() != NativeMode::off && (want_count > 0 || native_mode() == NativeMode::compare)) {
      if (g_native.file != file) native_run(file, want, TEST_STEPS);
      if (native_mode() == NativeMode::on) {
        if (passed.size() != n) passed.assign(n, PassedCheck{});
        for (size_t i = 0; i < n; i++) {
          if (!want[i] || !native_passed(file, i)) continue;
          const NativeResult &nr = g_native.results[i];
          passed[i].passed = passed[i].native = true;
          passed[i].cases = nr.cases;
          passed[i].seconds = nr.seconds;
          for (const ProcDecl *p : nr.executed)
            if (std::find(file->procs.begin(), file->procs.end(), p) != file->procs.end()) passed[i].executed.push_back(p);
          for (const ProcDecl *p : nr.committed)
            if (std::find(file->procs.begin(), file->procs.end(), p) != file->procs.end()) passed[i].committed.push_back(p);
          if (i < seq_cache_keys.size() && !seq_cache_keys[i].empty() && (i >= g_native.near_wall.size() || !g_native.near_wall[i])) {
            cutoff_save_check_verdict(file, seq_cache_keys[i], nr.cases, 0, 0, true, 0, 0, 0, passed[i].executed, passed[i].committed);
          }
        }
      }
    }
  }
  const bool has_prefilled = !parallel && !passed.empty();
  if (!dir.empty() && !path.empty() && !times.empty()) {
    std::string record;
    char seconds[64];
    for (const auto &[name, value] : times)
      if (name.find('\n') == std::string::npos) { snprintf(seconds, sizeof seconds, "%.3f\t", value); record += seconds + name + "\n"; }
    cache_record(dir, sha, record);
  }
  TimedLaps laps;  // --timings: authority.verdicts, the checks' results in order (and any check run here)
  const bool ok = parallel || has_prefilled
                      ? run_all_checks(file, TEST_STEPS, false, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, false,
                                       &passed, nullptr, nullptr, seq_cache_keys.empty() ? nullptr : &seq_cache_keys, seq_native_shrunk)
                      : run_all_checks(file, TEST_STEPS, false, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, false,
                                       nullptr, nullptr, nullptr, seq_cache_keys.empty() ? nullptr : &seq_cache_keys, seq_native_shrunk);
  laps.lap(parallel ? "authority.verdicts" : "authority.sequential");
  return ok;
}

// Starts unit `at`'s standalone check in a forked child, which exits 0 when
// the unit checks (or 2 if any file mutated on disk relative to parent `src`).
// *done gets the read end of a pipe only the child holds:
// it reads end-of-file when the child is gone. -1 when no child started.
static pid_t library_check_start(const Source *src, int32_t at, const EmitOptions &opts, bool run, int *done) {
  int fds[2];
  if (pipe(fds) != 0) return -1;
  fcntl(fds[0], F_SETFD, FD_CLOEXEC);
  fcntl(fds[1], F_SETFD, FD_CLOEXEC);
  fflush(stdout);
  fflush(stderr);
  const pid_t parent = getpid();
  pid_t pid = fork();
  if (pid < 0) { close(fds[0]); close(fds[1]); return -1; }
  if (pid == 0) {
    close(fds[0]);
    g_in_library_child = true;
    job_child(parent);
    g_native_say_fd = fcntl(2, F_DUPFD_CLOEXEC, 3);  // a coax bug in its native checks is still said (#13570)
    if (g_native_say_fd < 0) g_native_say_fd = 2;
    int null = open("/dev/null", O_WRONLY);
    if (null >= 0) { dup2(null, 1); dup2(null, 2); }
    g_timings.path.clear();
    g_timings.table = false;
    g_timings.source_map.clear();
    g_semantic.path.clear();
    g_error_count = 0;
    g_quiet_errors = true;  // its diagnostics would go nowhere; printing a long line's caret is not free
    Source s;
    Arena arena;
    File file;
    bool ok = front_end(src->units[(size_t)at]->canonical.c_str(), &s, &arena, &file, opts, 1, false, false, nullptr);
    // Single-snapshot consistency: if any loaded unit's bytes changed on disk
    // since the parent read its snapshot, refuse to poison the cache under the
    // parent's keys.
    std::unordered_map<std::string, const std::string *> parent_units;
    for (const auto &pu : src->units) if (pu) parent_units.emplace(pu->canonical, &pu->text);
    for (const auto &cu : s.units) {
      if (!cu) continue;
      auto pit = parent_units.find(cu->canonical);
      if (pit == parent_units.end() || cu->text != *pit->second) _exit(2);
    }
    if (ok && run) ok = run_compilation_checks(&file);
    if (ok && g_error_count == 0) {
      cutoff_record_standalone_unit(&file, opts, run);
      _exit(0);
    }
    _exit(1);
  }
  close(fds[1]);
  *done = fds[0];
  return pid;
}

static int library_check_finish(pid_t pid) {
  int status = 0;
  while (waitpid(pid, &status, 0) < 0) if (errno != EINTR) return 2;
  if (!WIFEXITED(status)) return 2;
  const int code = WEXITSTATUS(status);
  return (code == 0 || code == 1) ? code : 2;
}

// #authority check verdicts (ax-authority-check-cache). A compile of a
// program with an #authority unit runs every check it keeps; Everglade's take
// minutes. When they all pass, the compile records that in the check cache
// under the SHA-256 of the compiler binary, the options that change checking
// (the run-step budget used, including the entry file's #run_steps, the
// profile, arithmetic, build profile, library, Metal or CUDA), each unit's
// canonical path and SHA-256, the SHA-256 of the whole input when
// #import_proto generated part of it, and which units' checks library_units left out. A later
// compile with the same key skips run_compilation_checks. A failure is never
// recorded, so a failing program runs its checks, and reports the same
// diagnostics, every time. A passing record also replays its capacity facts. coax test,
// mutate and an --evidence record always run the checks.
// The compiler and the options that change checking, as a key's first lines
// ("" when this compiler can't hash itself).
static std::string authority_options(const File *file, const EmitOptions &opts) {
  const std::string compiler = compiler_hash();
  if (compiler.empty()) return "";
  return compiler + "\n" + "run_steps=" + std::to_string(file->run_steps) + " option_steps=" + std::to_string(opts.run_steps) +
         " given=" + std::to_string(opts.run_steps_given) + " development=" + std::to_string(opts.development) +
         " wrapping=" + std::to_string(opts.wrapping) + " profile=" + std::to_string(opts.profile_identity) +
         " near=" + std::to_string(capacity_near_percent()) + " library=" + std::to_string(file->library) + " metal=" + std::to_string(opts.metal) + " cuda=" +
         std::to_string(opts.cuda) + " metal_compute=" + std::to_string(opts.metal_compute) +
         " quantity_device=" + std::to_string(opts.quantity_device) + native_key() + " check_slots=" +
         std::to_string(g_check_slots ? g_check_slots : CB_test_slot_limit()) +
         (g_traversal_limit ? " traversal=" + std::to_string(g_traversal_limit) : std::string()) + "\n";
}
static std::string authority_key(const Source *src, const File *file, const EmitOptions &opts, const std::vector<bool> &dropped) {
  const std::string options = authority_options(file, opts);
  if (options.empty()) return "";
  std::string text = "coax.authority-check.v4\n" + options;
  for (size_t u = 0; u < src->units.size(); u++) {
    const SourceUnit &unit = *src->units[u];
    const std::string sha = unit_text_sha(unit);
    if (sha.empty()) return "";
    text += tree_path(unit.canonical) + "\t" + sha + (u < dropped.size() && dropped[u] ? "\tlibrary" : "") + "\n";
  }
  // Without generated text the input is the units above, in this order, and nothing else.
  if (src->generated.empty()) return debug_source_hash(text);
  const std::string all = debug_source_hash(src->text);
  if (all.empty()) return "";
  return debug_source_hash(text + "input\t" + all + "\n");
}

// When the whole-program verdict isn't cached, parallel_checks may still
// reuse each check that passed before with the same inputs (ax-check-reuse);
// its keys start with the compiler, the options and the left-out units.
static bool authority_checks(const Source *src, File *file, const EmitOptions &opts, const std::vector<bool> &dropped, bool mutation_lowering,
                             const std::vector<Token> &tokens) {
  const std::string key = mutation_lowering || !g_evidence.path.empty() || check_cache_disabled() ? "" : authority_key(src, file, opts, dropped);
  const std::string dir = library_cache_dir();
  std::string record;
  if (!dir.empty() && !key.empty() && read_record(dir + "/" + key, &record) && authority_restore_capacity(record)) {
    cache_touch(dir + "/" + key);
    g_authority_cached++;
    return true;
  }
  const int errors = g_error_count;
  if (!dir.empty() && !key.empty()) {
    std::string prefix = authority_options(file, opts);
    for (size_t u = 0; u < dropped.size(); u++) if (dropped[u]) prefix += "library\t" + tree_path(src->units[u]->canonical) + "\n";
    g_check_reuse.on = true;
    g_check_reuse.dir = dir;
    g_check_reuse.prefix = prefix;
    g_check_reuse.src = src;
    g_check_reuse.tokens = &tokens;
  }
  g_native_blocked = mutation_lowering;
  const bool ok = run_compilation_checks(file);
  g_native_blocked = false;
  g_check_reuse.on = false;
  g_check_reuse.tokens = nullptr;
  g_authority_checked++;
  if (!dir.empty() && ok && g_error_count == errors) cache_record(dir, key, authority_capacity_record());
  return ok;
}

// Which loaded units' check bodies this compile leaves out (library_checks).
static std::vector<bool> library_units(const Source *src, const std::vector<Token> &tokens, const EmitOptions &opts) {
  const size_t n = src->units.size();
  std::vector<bool> out(n, false);
  if (!g_library_checks || n < 2) return out;
  bool run = false;
  for (const auto &unit : src->units) run = run || unit->authority;
  std::vector<bool> proto(n, false);
  for (const Token &t : tokens)
    if (t.kind == Tok::directive && str_eq(t.text, "import_proto"))
      if (const SourceUnit *u = source_unit_at(src, t.loc))
        for (size_t i = 0; i < n; i++) if (src->units[i].get() == u) proto[i] = true;
  const std::string compiler = check_cache_disabled() ? std::string() : compiler_hash();
  const std::string dir = library_cache_dir();
  // Each unit's tokens' SHA-256 (library_key).
  std::vector<std::string> sums(n);
  if (!compiler.empty()) {
    // Without generated text a unit's tokens here are its own lex's, so their
    // sum is a fact about the unit's bytes, kept with its lex (UnitLex::token_sum).
    const bool own = src->generated.empty();
    std::vector<uint8_t> known(n, 0);
    bool any_unknown = false;
    for (size_t i = 0; i < n; i++) {
      if (own && src->units[i]->lexed && !src->units[i]->lexed->token_sum.empty()) {
        known[i] = 1;
        sums[i] = src->units[i]->lexed->token_sum;
      } else {
        any_unknown = true;
      }
    }
    if (any_unknown) {
      std::vector<std::string> bytes(n);
      size_t cur_u = 0;
      for (const Token &t : tokens) {
        if (t.kind == Tok::eof) continue;
        int32_t at = -1;
        const int32_t off = t.loc.offset;
        if (src->generated.empty()) {
          while (cur_u < n && off >= src->units[cur_u]->end) cur_u++;
          if (cur_u < n && off >= src->units[cur_u]->begin) at = (int32_t)cur_u;
          else at = source_unit_index(src, t.loc);
        } else {
          at = source_unit_index(src, t.loc);
        }
        if (at >= 0 && !known[(size_t)at]) ReuseIndex::put(bytes[(size_t)at], t);
      }
      burst(n, 1, [&](size_t begin, size_t end, unsigned) {
        for (size_t i = begin; i < end; i++) {
          if (known[i]) continue;
          sums[i] = debug_source_hash("coax.unit-tokens.v1\n" + bytes[i]);
        }
      });
      if (own) {
        for (size_t i = 0; i < n; i++) {
          if (!known[i] && src->units[i]->lexed && !sums[i].empty()) {
            src->units[i]->lexed->token_sum = sums[i];
            serve_keep_unit(src->units[i]->lexed);
          }
        }
      }
    }
  }
  // Share parent's already-lexed/syntax-checked/token-hashed UnitLexes via COW into forked library children.
  serve_seed_local_units(src);
  // Loaded units before their loaders, so a unit's own check reuses its libraries' verdicts.
  std::vector<int32_t> order;
  std::vector<uint8_t> state(n, 0);
  struct Task { int32_t unit; std::string key; bool authority, imports; };
  std::vector<Task> tasks;
  std::vector<TimedLibrary> timed(n);
  std::function<void(int32_t)> post = [&](int32_t u) {
    if (state[(size_t)u]) return;
    state[(size_t)u] = 1;
    for (int32_t next : src->units[(size_t)u]->loads) post(next);
    order.push_back(u);
  };
  post(0);
  std::vector<std::vector<int32_t>> closures(n);
  for (int32_t u : order) {
    closures[(size_t)u] = library_closure(src, u);
    bool authority = false, imports = false;
    for (int32_t c : closures[(size_t)u]) { authority = authority || src->units[(size_t)c]->authority; imports = imports || proto[(size_t)c]; }
    if (!SU_library_checks(u == 0, authority, imports, true)) continue;  // no check can change the answer
    const std::string &canonical = src->units[(size_t)u]->canonical;
    auto known = g_library_verdicts.find(canonical + (run ? "\nrun" : ""));
    if (known != g_library_verdicts.end()) { out[(size_t)u] = SU_library_checks(false, authority, imports, known->second); continue; }
    const auto began = std::chrono::steady_clock::now();
    const std::string key = library_key(src, u, opts, compiler, run, sums, &closures[(size_t)u]);
    std::string record;
    if (!dir.empty() && !key.empty() && read_record(dir + "/" + key, &record) && (record == "checks\n" || record == "does not check alone\n")) {
      cache_touch(dir + "/" + key);
      const bool verdict = record == "checks\n";
      g_library_cached++;
      if (g_timings.on()) timed[(size_t)u] = {canonical, seconds_since(began), true, verdict};
      g_library_verdicts[canonical + (run ? "\nrun" : "")] = verdict;
      out[(size_t)u] = SU_library_checks(false, authority, imports, verdict);
      continue;
    }
    if (!dir.empty() && !key.empty() && cutoff_try_library_reads(src, u, opts, compiler, run, dir, sums, closures[(size_t)u], key, g_library_verdicts)) {
      g_library_cached++;
      if (g_timings.on()) timed[(size_t)u] = {canonical, seconds_since(began), true, true};
      g_library_verdicts[canonical + (run ? "\nrun" : "")] = true;
      out[(size_t)u] = SU_library_checks(false, authority, imports, true);
      continue;
    }
    tasks.push_back({u, key, authority, imports});
  }
  // The standalone checks, in forked children, up to check_jobs() at once
  // (ax-parallel-library-checks). A unit's check starts only when every unit
  // it loads, directly or not, has its verdict, so its child reuses them as
  // a sequential run's would; a child sees only its own #load closure, so
  // the verdicts are the sequential ones in any order. Units start in the
  // sequential order.
  // (Only units before it in that order: in a #load cycle, a sequential run
  // checks the later unit inside the child, and so does this.)
  std::set<int32_t> waiting;
  std::vector<std::vector<int32_t>> needs(tasks.size());
  for (size_t i = 0; i < tasks.size(); i++) {
    for (int32_t c : closures[(size_t)tasks[i].unit])
      if (waiting.count(c)) needs[i].push_back(c);
    waiting.insert(tasks[i].unit);
  }
  struct Running { pid_t pid; int fd; size_t task; std::chrono::steady_clock::time_point began; };
  std::vector<Running> running;
  std::vector<bool> started(tasks.size(), false);
  const uint64_t jobs = check_jobs();
  JobSlots workers(jobs);  // each child is one worker from the machine-wide pool
  auto decide = [&](size_t i, int rc, double seconds) {
    const Task &t = tasks[i];
    const bool verdict = rc == 0;
    const std::string &canonical = src->units[(size_t)t.unit]->canonical;
    g_library_checked++;
    if (!dir.empty() && (rc == 0 || rc == 1)) cache_record(dir, t.key, verdict ? "checks\n" : "does not check alone\n");
    if (g_timings.on()) timed[(size_t)t.unit] = {canonical, seconds, false, verdict};
    g_library_verdicts[canonical + (run ? "\nrun" : "")] = verdict;
    waiting.erase(t.unit);
    out[(size_t)t.unit] = SU_library_checks(false, t.authority, t.imports, verdict);
  };
  for (size_t finished = 0; finished < tasks.size();) {
    bool ready_left = false;  // a ready unit waits for a worker
    for (size_t i = 0; i < tasks.size() && running.size() < jobs; i++) {
      if (started[i]) continue;
      bool ready = true;
      for (int32_t c : needs[i]) ready = ready && !waiting.count(c);
      if (!ready) continue;
      if (!dir.empty() && !tasks[i].key.empty()) {
        const auto check_began = std::chrono::steady_clock::now();
        if (cutoff_try_library_reads(src, tasks[i].unit, opts, compiler, run, dir, sums, closures[(size_t)tasks[i].unit], tasks[i].key, g_library_verdicts)) {
          const std::string &canonical = src->units[(size_t)tasks[i].unit]->canonical;
          started[i] = true;
          g_library_cached++;
          if (g_timings.on()) timed[(size_t)tasks[i].unit] = {canonical, seconds_since(check_began), true, true};
          g_library_verdicts[canonical + (run ? "\nrun" : "")] = true;
          waiting.erase(tasks[i].unit);
          out[(size_t)tasks[i].unit] = SU_library_checks(false, tasks[i].authority, tasks[i].imports, true);
          finished++;
          continue;
        }
      }
      if (!workers.start()) { ready_left = true; break; }
      const auto began = std::chrono::steady_clock::now();
      int fd = -1;
      const pid_t pid = library_check_start(src, tasks[i].unit, opts, run, &fd);
      if (pid < 0) workers.stop();
      if (pid < 0 && !running.empty()) break;  // no process to spare: wait for one to end
      started[i] = true;
      if (pid < 0) { decide(i, 2, seconds_since(began)); finished++; continue; }  // as a sequential run decides it
      running.push_back({pid, fd, i, began});
    }
    if (running.empty()) continue;
    std::vector<pollfd> fds;
    for (const Running &r : running) fds.push_back({r.fd, POLLIN, 0});
    if (poll(fds.data(), fds.size(), ready_left ? 250 : -1) < 0) {
      if (errno == EINTR) continue;
      for (pollfd &f : fds) f.revents = POLLHUP;  // can't watch the pipes: wait for each child in turn
    }
    for (size_t k = running.size(); k-- > 0;) {
      if (!(fds[k].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) continue;
      const Running r = running[k];
      close(r.fd);
      running.erase(running.begin() + (std::ptrdiff_t)k);
      workers.stop();
      const int rc = library_check_finish(r.pid);
      decide(r.task, rc, seconds_since(r.began));
      finished++;
    }
  }
  if (g_timings.on())
    for (int32_t u : order)
      if (!timed[(size_t)u].path.empty()) g_timings.libraries.push_back(timed[(size_t)u]);
  return out;
}

// Removes the tokens of each file-scope #test and #forall (SU_check_spans)
// in the units library_units chose.
static void drop_library_checks(const Source *src, const std::vector<bool> &units, std::vector<Token> *tokens) {
  bool any = false;
  for (bool u : units) any = any || u;
  if (!any) return;
  std::vector<coax_t_SU_Token> records;
  records.reserve(tokens->size());
  for (const Token &t : *tokens) {
    const Str text = t.kind == Tok::string_lit ? t.string_value : t.text;
    records.push_back({(uint32_t)t.kind, {text.data, text.count}, t.loc.offset, t.loc.offset + t.text.count});
  }
  std::vector<coax_t_SU_CheckSpan> spans(tokens->size() / 3 + 1);
  const int64_t n = SU_check_spans({records.data(), (int64_t)records.size()}, {spans.data(), (int64_t)spans.size()});
  if (n < 0) return;  // cannot happen: a span holds at least three tokens
  std::vector<bool> drop(tokens->size(), false);
  for (int64_t i = 0; i < n; i++) {
    const Token &first = (*tokens)[(size_t)spans[(size_t)i].first], &last = (*tokens)[(size_t)spans[(size_t)i].last];
    const int32_t u = source_unit_index(src, first.loc);
    if (u >= 1 && units[(size_t)u] && last.loc.offset < src->units[(size_t)u]->end)
      for (int64_t k = spans[(size_t)i].first; k <= spans[(size_t)i].last; k++) drop[(size_t)k] = true;
  }
  std::vector<Token> kept;
  kept.reserve(tokens->size());
  for (size_t i = 0; i < tokens->size(); i++) if (!drop[i]) kept.push_back((*tokens)[i]);
  *tokens = std::move(kept);
}

// lex, parse, check and evaluate; then produce the requested text.
// library: no main is required (1: lib, header and --library; 2: test, check, c
// and the reports, when the file exports or has no main; 0: run and build).
// header_path: also write the C header (`coax c FILE --library --header out.h`).
// An #authority file's checks run on every compile: a failing check fails
// the build. run_checks is false for coax test and mutate, which run them.
// parsed: coax query's snapshot of the parse; it also stops after checking,
// so constants and defaults keep the expressions their names were written in.
struct QueryParsed;
static void query_snapshot(QueryParsed *parsed, const File *file);
// Published declaration/query inventories have no sum/case records. Refuse the
// complete requested inventory rather than silently omit new checked facts.
// This is a transport-profile limit, not type/handling admission in the host.
struct LegacySumInventory {
  bool found = false;
  Loc witness{};
  std::set<Type> types;
  void mark(Loc loc) { if (!found) witness = loc; found = true; }
  void type(Type t, Loc loc) {
    if (!t || found || !types.insert(t).second) return;
    if (is_sum(t)) { mark(loc); return; }
    if (t->kind == TypeKind::array || t->kind == TypeKind::view) type(t->elem, loc);
    if (t->kind == TypeKind::struct_ && t->struct_decl)
      for (const Field &f : t->struct_decl->fields) type(f.type, f.loc);
  }
  void syntax(const TypeExpr *t) {
    if (!t || found) return;
    if (t->kind == TypeExpr::optional ||
        (t->kind == TypeExpr::named && str_eq(t->name, "Result"))) { mark(t->loc); return; }
    syntax(t->elem); expr(t->length);
    for (const TypeArgument &arg : t->args) { syntax(arg.type); expr(arg.length); }
  }
  void expr(const Expr *e) {
    if (!e || found) return;
    if (e->kind == ExprKind::sum || e->kind == ExprKind::null_ ||
        e->kind == ExprKind::some || e->kind == ExprKind::try_ ||
        e->kind == ExprKind::or_else) { mark(e->loc); return; }
    type(e->type, e->loc); syntax(e->type_expr);
    expr(e->lhs); expr(e->rhs); expr(e->third);
    for (const Expr *a : e->args) expr(a);
    for (const FieldInit &f : e->fields) expr(f.value);
  }
  void stmt(const Stmt *s) {
    if (!s || found) return;
    if (s->kind == StmtKind::switch_) { mark(s->loc); return; }
    type(s->type, s->loc); syntax(s->type_expr);
    expr(s->expr); expr(s->expr2); expr(s->target);
    for (const Stmt *c : s->body) stmt(c);
    stmt(s->then_); stmt(s->else_);
  }
  void proc(const ProcDecl *p) {
    type(p->ret, p->loc); syntax(p->ret_expr);
    for (const Param &a : p->params) { type(a.type, a.loc); syntax(a.type_expr); }
    for (const ContractClause &c : p->contracts) expr(c.expr);
    stmt(p->body);
  }
  bool file(const File *f) {
    for (const UnionDecl *d : f->unions) mark(d->loc);
    for (const StructDecl *d : f->structs) {
      for (const Field &a : d->fields) { type(a.type, a.loc); syntax(a.type_expr); expr(a.init); }
      for (const ContractClause &c : d->invariants) expr(c.expr);
    }
    for (const StructDecl *d : f->generic_structs) {
      for (const Field &a : d->fields) { syntax(a.type_expr); expr(a.init); }
      for (const ContractClause &c : d->invariants) expr(c.expr);
    }
    for (const ConstDecl *d : f->constants) expr(d->expr);
    for (const ProcDecl *p : f->procs) proc(p);
    for (const ProcDecl *p : f->generics) proc(p);
    for (const CheckDecl *c : f->checks) if (c->proc) proc(c->proc);
    for (const Expr *a : f->assertions) expr(a);
    return found;
  }
};
static bool legacy_sum_procedure(const ProcDecl *proc) {
  LegacySumInventory inventory;
  inventory.proc(proc);
  return inventory.found;
}
// Checked tree nodes under a declaration (--timings "declarations" work units).
static uint64_t tree_nodes(const Expr *e) {
  if (!e) return 0;
  uint64_t n = 1 + tree_nodes(e->lhs) + tree_nodes(e->rhs) + tree_nodes(e->third);
  for (const Expr *a : e->args) n += tree_nodes(a);
  for (const FieldInit &f : e->fields) n += tree_nodes(f.value);
  return n;
}
static uint64_t tree_nodes(const Stmt *s) {
  if (!s) return 0;
  uint64_t n = 1 + tree_nodes(s->expr) + tree_nodes(s->expr2) + tree_nodes(s->target) + tree_nodes(s->then_) + tree_nodes(s->else_);
  for (const Stmt *c : s->body) n += tree_nodes(c);
  for (const SwitchCase *c : s->cases) if (c) n += 1 + tree_nodes(c->body);
  return n;
}
// Each checked declaration's own nodes; an instance's go to its template.
static void record_tree_costs(const File *file) {
  if (!g_timings.on()) return;
  for (const ProcDecl *p : file->procs) {
    const ProcDecl *o = p->origin ? p->origin : p;
    DeclCost *cost = g_decl_costs.at(file, o, "procedure", o->name, o->loc);
    const uint64_t n = 1 + p->params.count + tree_nodes(p->body);
    if (p->origin) { cost->instances++; cost->instance_nodes += n; } else cost->nodes += n;
  }
  for (const ProcDecl *p : file->generics) if (!p->origin) g_decl_costs.at(file, p, "procedure", p->name, p->loc)->nodes += 1 + p->params.count + tree_nodes(p->body);
  for (const ConstDecl *c : file->constants) g_decl_costs.at(file, c, "constant", c->name, c->loc)->nodes += 1 + tree_nodes(c->expr);
  for (const StructDecl *d : file->structs) {
    if (d->origin) { DeclCost *cost = g_decl_costs.at(file, d->origin, "struct", d->origin->name, d->origin->loc); cost->instances++; cost->instance_nodes += 1 + d->fields.count; continue; }
    uint64_t n = 1 + d->fields.count;
    for (const Field &f : d->fields) n += tree_nodes(f.init);
    g_decl_costs.at(file, d, "struct", d->name, d->loc)->nodes += n;
  }
}
// What the parse and the command say of how a file is checked. The changed
// bodies' check (skeleton.cpp) checks its emptied program the same way.
static void check_options(File *file, const EmitOptions &opts, int library) {
  // library 2: the command links no program, so a file that exports, or that
  // has no main at all, is checked and emitted as a library (#13125).
  bool exports = false, entry = false;
  for (const ProcDecl *p : file->procs) { exports = exports || p->export_c; entry = entry || str_eq(p->name, "main"); }
  file->library = library == 1 || (library == 2 && (exports || !entry));
  file->metal = opts.metal;
  file->quantity_device=opts.quantity_device;
  file->execution_profile=std::to_string(opts.profile_identity);
}
}  // namespace coax
namespace coax {
#ifdef COAX_BOOTSTRAP_IMPORTER
struct PassedSkeleton { std::string options; };
bool passed_same_options(const PassedSkeleton &a, const PassedSkeleton &b) { return a.options == b.options; }
std::string passed_record(const std::string &, const PassedSkeleton &) { return {}; }
std::shared_ptr<const PassedSkeleton> passed_parse(const std::string &, std::string *) { return nullptr; }
struct SkeletonNow { PassedSkeleton skeleton; bool made = false; };
struct SkeletonJob {
  pid_t pid = -1;
  std::vector<CheckCapture::Error> errors;
  bool answer(int = 0) { return false; }
  void stop() {}
};
static bool skeleton_off() { return true; }
static bool skeleton_make(const Source *, const std::vector<Token> &, const std::string &, SkeletonNow *) { return false; }
static void skeleton_passed(SkeletonNow *, const std::vector<Token> &, const File *) {}
static void skeleton_start(SkeletonJob *, const Source *, const std::vector<Token> &, const SkeletonNow &, const EmitOptions &, int) {}
#else
struct PassedSkeleton {
  std::string options, units, bytes;
  std::vector<coax_t_DRS_Item> items;
  bool settled = false;
  CheckUsage used;
};
static coax_t_DRS_Usage drs_usage_of(const CheckUsage &u) {
  return {u.nodes, u.input, u.instances, u.instance_limit, u.types, u.type_limit, u.bytes, u.byte_limit};
}
bool passed_same_options(const PassedSkeleton &a, const PassedSkeleton &b) {
  return DRS_same_options({a.options.data(), (int64_t)a.options.size()}, {b.options.data(), (int64_t)b.options.size()});
}
std::string passed_record(const std::string &entry, const PassedSkeleton &p) {
  size_t cap = p.bytes.size() + p.items.size() * 64 + p.units.size() + entry.size() + p.options.size() + 512;
  for (;; cap *= 2) {
    std::vector<uint8_t> buf(cap);
    const auto r = DRS_passed_encode({entry.data(), (int64_t)entry.size()}, {p.options.data(), (int64_t)p.options.size()},
                                     {p.units.data(), (int64_t)p.units.size()}, p.settled, drs_usage_of(p.used),
                                     {p.items.data(), (int64_t)p.items.size()}, {p.bytes.data(), (int64_t)p.bytes.size()}, {buf.data(), (int64_t)cap});
    if (!r.overflow) return r.ok ? std::string((const char *)buf.data(), (size_t)r.written) : std::string();
  }
}
std::shared_ptr<const PassedSkeleton> passed_parse(const std::string &record, std::string *entry) {
  for (size_t cap = std::max<size_t>(64, record.size() / 48 + 4);; cap *= 2) {
    auto p = std::make_shared<PassedSkeleton>();
    p->items.resize(cap);
    const auto r = DRS_passed_decode({record.data(), (int64_t)record.size()}, {p->items.data(), (int64_t)cap});
    if (r.overflow) continue;
    if (!r.ok) return nullptr;
    p->items.resize((size_t)r.item_count);
    *entry = std::string(r.entry.data ? r.entry.data : "", (size_t)r.entry.count);
    p->options.assign(r.options.data ? r.options.data : "", (size_t)r.options.count);
    p->units.assign(r.units.data ? r.units.data : "", (size_t)r.units.count);
    p->settled = r.settled;
    p->used = {r.used.nodes, r.used.input, r.used.instances, r.used.instance_limit, r.used.types, r.used.type_limit, r.used.bytes, r.used.byte_limit};
    p->bytes.assign(r.bytes.data ? r.bytes.data : "", (size_t)r.bytes.count);
    return p;
  }
}
static bool skeleton_off() {
  const char *env = getenv("COAX_SKELETON");
  return env && DRS_is_off({env, (int64_t)strlen(env)});
}
static std::vector<coax_t_DRS_Tok> drs_tokens(const std::vector<Token> &tk) {
  std::vector<coax_t_DRS_Tok> out(tk.size());
  for (size_t i = 0; i < tk.size(); i++) {
    const Token &t = tk[i];
    uint64_t fbits = 0;
    memcpy(&fbits, &t.float_value, 8);
    out[i] = {(uint8_t)t.kind, t.loc.offset, {t.text.data, t.text.count}, t.int_value, fbits, t.float_bits, {t.string_value.data, t.string_value.count}};
  }
  return out;
}
static std::vector<coax_t_DRS_Decl> drs_decls(const File *file) {
  std::vector<coax_t_DRS_Decl> out;
  auto other = [&](Loc loc) {
    coax_t_DRS_Decl d{};
    d.kind = 0;
    d.offset = loc.offset;
    out.push_back(d);
  };
  for (const StructDecl *d : file->structs) if (!d->origin && !is_builtin_meta_struct(d)) other(d->loc);
  for (const StructDecl *d : file->generic_structs) other(d->loc);
  for (const EnumDecl *d : file->enums) other(d->loc);
  for (const UnionDecl *d : file->unions) other(d->loc);
  for (const ConstDecl *d : file->constants) other(d->loc);
  for (const CheckDecl *c : file->checks) {
    const ProcDecl *p = c->proc;
    const bool hb = p && p->body && p->body->kind == StmtKind::block;
    coax_t_DRS_Decl d{};
    d.kind = 1;
    d.offset = c->loc.offset;
    d.has_proc = p != nullptr;
    d.proc_offset = p ? p->loc.offset : 0;
    d.proc_name = p ? coax_string{p->name.data, p->name.count} : coax_string{nullptr, 0};
    d.proc_generic = p && (p->generic || p->origin != nullptr);
    d.proc_foreign = p && p->foreign;
    d.has_block_body = hb;
    d.body_offset = hb ? p->body->loc.offset : 0;
    out.push_back(d);
  }
  auto add_proc = [&](const ProcDecl *p) {
    if (p->origin) return;
    const bool hb = p->body && p->body->kind == StmtKind::block;
    coax_t_DRS_Decl d{};
    d.kind = 2;
    d.offset = p->loc.offset;
    d.has_proc = true;
    d.proc_offset = p->loc.offset;
    d.proc_name = {p->name.data, p->name.count};
    d.proc_generic = p->generic;
    d.proc_foreign = p->foreign;
    d.has_block_body = hb;
    d.body_offset = hb ? p->body->loc.offset : 0;
    out.push_back(d);
  };
  for (const ProcDecl *p : file->procs) add_proc(p);
  for (const ProcDecl *p : file->generics) add_proc(p);
  return out;
}
struct SkeletonNow {
  std::vector<coax_t_DRS_Range> ranges;
  PassedSkeleton skeleton;
  bool made = false;
};
static bool skeleton_make(const Source *src, const std::vector<Token> &tk, const std::string &options, SkeletonNow *out) {
  if (src->units.empty() || tk.empty()) return false;
  const auto dtk = drs_tokens(tk);
  std::vector<coax_t_DRS_UnitSpan> spans(src->units.size());
  for (size_t u = 0; u < src->units.size(); u++) spans[u] = {src->units[u]->begin, src->units[u]->end};
  std::vector<int64_t> uord(src->units.size());
  for (size_t rcap = std::max<size_t>(64, tk.size() / 4 + 4);; rcap *= 2) {
    out->ranges.resize(rcap);
    const auto sr = DRS_split_items({spans.data(), (int64_t)spans.size()}, {dtk.data(), (int64_t)dtk.size()}, {uord.data(), (int64_t)uord.size()}, {out->ranges.data(), (int64_t)rcap});
    if (sr.overflow) continue;
    if (!sr.ok) return false;
    out->ranges.resize((size_t)sr.count);
    break;
  }
  std::vector<std::string> tpaths(src->units.size());
  std::vector<coax_t_DRS_UnitMeta> umeta(src->units.size());
  std::vector<int64_t> loads, atargets;
  std::vector<bool> cloads;
  std::vector<coax_string> anames, enames;
  for (size_t u = 0; u < src->units.size(); u++) {
    const SourceUnit &su = *src->units[u];
    tpaths[u] = tree_path(su.canonical);
    const int64_t ls = (int64_t)loads.size(), as = (int64_t)anames.size(), es = (int64_t)enames.size();
    for (size_t l = 0; l < su.loads.size(); l++) { loads.push_back(su.loads[l]); cloads.push_back(su.check_loads[l]); }
    for (const auto &a : su.aliases) { anames.push_back({a.name.data(), (int64_t)a.name.size()}); atargets.push_back(a.target); }
    for (const auto &e : su.exports) enames.push_back({e.name.data(), (int64_t)e.name.size()});
    umeta[u] = {{tpaths[u].data(), (int64_t)tpaths[u].size()}, {su.module.data(), (int64_t)su.module.size()}, su.claims, su.authority,
                ls, (int64_t)su.loads.size(), as, (int64_t)su.aliases.size(), es, (int64_t)su.exports.size()};
  }
  std::unique_ptr<bool[]> cl_raw(new bool[std::max<size_t>(1, cloads.size())]);
  for (size_t i = 0; i < cloads.size(); i++) cl_raw[i] = cloads[i];
  for (size_t ucap = 1024;; ucap *= 2) {
    std::vector<uint8_t> ubuf(ucap);
    const auto ur = DRS_format_units({umeta.data(), (int64_t)umeta.size()}, {loads.data(), (int64_t)loads.size()}, {cl_raw.get(), (int64_t)cloads.size()},
                                     {anames.data(), (int64_t)anames.size()}, {atargets.data(), (int64_t)atargets.size()}, {enames.data(), (int64_t)enames.size()}, {ubuf.data(), (int64_t)ucap});
    if (!ur.overflow) { out->skeleton.units.assign((const char *)ubuf.data(), (size_t)ur.written); break; }
  }
  out->skeleton.options = options;
  out->skeleton.items.resize(out->ranges.size());
  for (size_t bcap = std::max<size_t>(512, dtk.size() * 16);; bcap *= 2) {
    std::vector<uint8_t> bbuf(bcap);
    const auto er = DRS_encode_items({dtk.data(), (int64_t)dtk.size()}, {out->ranges.data(), (int64_t)out->ranges.size()},
                                     {out->skeleton.items.data(), (int64_t)out->skeleton.items.size()}, {bbuf.data(), (int64_t)bcap});
    if (!er.overflow) { out->skeleton.bytes.assign((const char *)bbuf.data(), (size_t)er.written); break; }
  }
  out->made = true;
  return true;
}
static void skeleton_passed(SkeletonNow *now, const std::vector<Token> &tk, const File *file) {
  const auto dtk = drs_tokens(tk);
  const auto decls = drs_decls(file);
  const size_t n = now->ranges.size();
  std::vector<int64_t> by_item(n);
  std::vector<uint8_t> claims(n);
  std::unique_ptr<bool[]> elid(new bool[std::max<size_t>(1, n)]);
  if (DRS_mark_bodies({dtk.data(), (int64_t)dtk.size()}, {now->ranges.data(), (int64_t)n}, {decls.data(), (int64_t)decls.size()},
                      {by_item.data(), (int64_t)n}, {claims.data(), (int64_t)n}, {elid.get(), (int64_t)n})) {
    for (size_t k = 0; k < n; k++) now->skeleton.items[k].elidable = elid[k];
  }
  now->skeleton.used = g_check_usage;
  now->skeleton.settled = true;
  const uint32_t np = capacity_near_percent();
  for (const auto &[name, c] : g_capacity) if (DRS_near(c.used, c.limit, np)) now->skeleton.settled = false;
}
struct SkeletonJob {
  pid_t pid = -1;
  int fd = -1;
  bool asked = false, definite = false;
  std::vector<CheckCapture::Error> errors;
  std::string in;
  std::chrono::steady_clock::time_point began;
  ~SkeletonJob() { stop(); }
  void stop() {
    if (fd >= 0) { close(fd); fd = -1; }
    if (pid > 0) { kill(pid, SIGKILL); int st; while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {} pid = -1; }
  }
  bool answer(int wait_ms = 0) {
    if (asked) return definite;
    if (pid <= 0) return false;
    const bool debug = getenv("COAX_SKELETON_DEBUG") != nullptr;
    char buffer[1 << 14];
    for (;;) {
      pollfd p{fd, POLLIN, 0};
      const int ready = poll(&p, 1, wait_ms);
      if (ready < 0 && errno == EINTR) continue;
      if (ready <= 0) { if (debug) fprintf(stderr, "coax skeleton: no answer yet after %.3f s\n", seconds_since(began)); return false; }
      const ssize_t n = read(fd, buffer, sizeof buffer);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) break;
      in.append(buffer, (size_t)n);
    }
    asked = true;
    close(fd); fd = -1;
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    pid = -1;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return false;
    for (size_t ecap = 16;; ecap *= 2) {
      std::vector<coax_t_DRS_Error> eout(ecap);
      const auto dr = DRS_decode_child_reply({in.data(), (int64_t)in.size()}, {eout.data(), (int64_t)ecap});
      if (dr.overflow) continue;
      if (!dr.ok) return false;
      for (int64_t i = 0; i < dr.error_count; i++) {
        const auto &e = eout[(size_t)i];
        errors.push_back({{(int32_t)e.line, (int32_t)e.col, (int32_t)e.offset},
                          std::string(e.code.data ? e.code.data : "", (size_t)e.code.count),
                          std::string(e.message.data ? e.message.data : "", (size_t)e.message.count),
                          std::string(e.fix.data ? e.fix.data : "", (size_t)e.fix.count)});
      }
      if (debug) fprintf(stderr, "coax skeleton: %.*s, read at %.3f s\n", (int)dr.why.count, dr.why.data ? dr.why.data : "", seconds_since(began));
      return definite = !errors.empty();
    }
  }
};
[[noreturn]] static void skeleton_child(int out, const Source *src, const std::vector<Token> &tk, const SkeletonNow &now, const PassedSkeleton &was,
                                        const std::vector<int64_t> &changed, const EmitOptions &opts, int library) {
  const auto began = std::chrono::steady_clock::now();
  double parsed = 0;
  const int null = open("/dev/null", O_RDWR);
  if (null >= 0) { dup2(null, 0); dup2(null, 1); dup2(null, 2); }
  auto leave = [&](const std::string &why, const std::vector<coax_t_DRS_Error> &errs) {
    char took[96];
    snprintf(took, sizeof took, " (the child took %.3f s, its parse %.3f s)", seconds_since(began), parsed);
    const std::string full = why + took;
    for (size_t cap = std::max<size_t>(512, full.size() + errs.size() * 256);; cap *= 2) {
      std::vector<uint8_t> buf(cap);
      const auto r = DRS_encode_child_reply({full.data(), (int64_t)full.size()}, {errs.data(), (int64_t)errs.size()}, {buf.data(), (int64_t)cap});
      if (r.overflow) continue;
      size_t sent = 0;
      while (sent < (size_t)r.written) {
        const ssize_t n = write(out, buf.data() + sent, (size_t)r.written - sent);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        sent += (size_t)n;
      }
      _exit(0);
    }
  };
  const std::vector<coax_t_DRS_Error> none;
  const size_t nr = now.ranges.size();
  std::vector<uint8_t> is_ch(std::max<size_t>(1, nr), 0);
  std::vector<int64_t> kidx(std::max<size_t>(1, tk.size()));
  const int64_t kn = DRS_filter_kept((int64_t)tk.size(), {now.ranges.data(), (int64_t)nr}, {was.items.data(), (int64_t)was.items.size()},
                                     {changed.data(), (int64_t)changed.size()}, {is_ch.data(), (int64_t)nr}, {kidx.data(), (int64_t)kidx.size()});
  if (kn < 0) leave("the emptied program does not parse", none);
  std::vector<Token> kept((size_t)kn);
  for (int64_t i = 0; i < kn; i++) kept[(size_t)i] = tk[(size_t)kidx[(size_t)i]];
  Arena arena;
  File file;
  if (!parse(&arena, src, kept, &file, opts.development)) leave("the emptied program does not parse", none);
  parsed = seconds_since(began);
  check_options(&file, opts, library);
  const auto dtk = drs_tokens(tk);
  const auto decls = drs_decls(&file);
  std::vector<int64_t> by_item(std::max<size_t>(1, nr));
  std::vector<uint8_t> claims(std::max<size_t>(1, nr));
  std::unique_ptr<bool[]> elid(new bool[std::max<size_t>(1, nr)]);
  if (!DRS_mark_bodies({dtk.data(), (int64_t)dtk.size()}, {now.ranges.data(), (int64_t)nr}, {decls.data(), (int64_t)decls.size()},
                       {by_item.data(), (int64_t)nr}, {claims.data(), (int64_t)nr}, {elid.get(), (int64_t)nr}) ||
      !DRS_bodies_agree({was.items.data(), (int64_t)was.items.size()}, {elid.get(), (int64_t)nr})) {
    leave("an item's brace group is no longer a body", none);
  }
  CheckCapture capture;
  g_check_capture = &capture;
  const bool passed = check(&arena, &file, false);
  std::vector<coax_t_DRS_CapEntry> caps;
  for (const auto &[name, c] : g_capacity) caps.push_back({{name.data(), (int64_t)name.size()}, c.used, c.limit});
  std::vector<coax_t_DRS_Error> cerrs(capture.errors.size()), eout(std::max<size_t>(1, capture.errors.size()));
  for (size_t i = 0; i < capture.errors.size(); i++) {
    const auto &e = capture.errors[i];
    cerrs[i] = {e.loc.line, e.loc.col, e.loc.offset, {e.code.data(), (int64_t)e.code.size()}, {e.message.data(), (int64_t)e.message.size()}, {e.fix.data(), (int64_t)e.fix.size()}};
  }
  for (size_t wcap = 512;; wcap *= 2) {
    std::vector<uint8_t> wbuf(wcap);
    const auto v = DRS_judge_child(passed, capture.refused, capacity_near_percent(), {caps.data(), (int64_t)caps.size()},
                                   drs_usage_of(g_check_usage), drs_usage_of(was.used), {dtk.data(), (int64_t)dtk.size()},
                                   {now.ranges.data(), (int64_t)nr}, {was.items.data(), (int64_t)was.items.size()}, {is_ch.data(), (int64_t)nr},
                                   (int64_t)changed.size(), kn, {cerrs.data(), (int64_t)cerrs.size()}, {eout.data(), (int64_t)eout.size()}, {wbuf.data(), (int64_t)wcap});
    if (v.overflow) continue;
    eout.resize(v.definite ? (size_t)v.error_count : 0);
    leave(std::string((const char *)wbuf.data(), (size_t)v.why_len), eout);
  }
}
static void skeleton_start(SkeletonJob *job, const Source *src, const std::vector<Token> &tk, const SkeletonNow &now, const EmitOptions &opts, int library) {
  if (!now.made || skeleton_off()) return;
  std::shared_ptr<const PassedSkeleton> was;
  std::vector<int64_t> changed;
  const bool debug = getenv("COAX_SKELETON_DEBUG") != nullptr;
  const auto remembered = serve_passed(tree_path(src->units[0]->canonical));
  if (debug && remembered.empty()) fprintf(stderr, "coax skeleton: no compile of this entry is remembered\n");
  for (const auto &p : remembered) {
    changed.resize(std::max<size_t>(1, now.skeleton.items.size()));
    std::string why;
    bool ok = false;
    for (size_t wcap = 256;; wcap *= 2) {
      std::vector<uint8_t> wbuf(wcap);
      const auto cr = DRS_changed(p->settled, {p->options.data(), (int64_t)p->options.size()}, {p->units.data(), (int64_t)p->units.size()},
                                  {p->items.data(), (int64_t)p->items.size()}, {p->bytes.data(), (int64_t)p->bytes.size()},
                                  {now.skeleton.options.data(), (int64_t)now.skeleton.options.size()}, {now.skeleton.units.data(), (int64_t)now.skeleton.units.size()},
                                  {now.skeleton.items.data(), (int64_t)now.skeleton.items.size()}, {now.skeleton.bytes.data(), (int64_t)now.skeleton.bytes.size()},
                                  {changed.data(), (int64_t)changed.size()}, {wbuf.data(), (int64_t)wcap});
      if (cr.overflow) continue;
      ok = cr.ok;
      if (ok) changed.resize((size_t)cr.count);
      else why.assign((const char *)wbuf.data(), (size_t)cr.why_len);
      break;
    }
    if (ok) { was = p; break; }
    if (debug) fprintf(stderr, "coax skeleton: a remembered compile is not used: %s\n", why.c_str());
  }
  if (debug && was && changed.empty()) fprintf(stderr, "coax skeleton: no body changed\n");
  if (!was || changed.empty()) return;
  int ends[2];
  if (pipe(ends) != 0) return;
  fflush(stdout);
  fflush(stderr);
  const pid_t parent = getpid();
  const pid_t pid = fork();
  if (pid < 0) { close(ends[0]); close(ends[1]); return; }
  if (pid == 0) {
    close(ends[0]);
    job_child(parent);
    serve_detach();
    skeleton_child(ends[1], src, tk, now, *was, changed, opts, library);
  }
  close(ends[1]);
  fcntl(ends[0], F_SETFD, FD_CLOEXEC);
  job->pid = pid;
  job->fd = ends[0];
  job->began = std::chrono::steady_clock::now();
}
#endif
}  // namespace coax
namespace coax {
static bool front_end(const char *path, Source *src, Arena *arena, File *file, const EmitOptions &opts, int library,
                      bool run_checks = true, bool mutation_lowering = false, QueryParsed *parsed = nullptr);
static bool front_end(const char *path, Source *src, Arena *arena, File *file, const EmitOptions &opts, int library,
                      bool run_checks, bool mutation_lowering, QueryParsed *parsed) {
  g_native_opts = opts;
  std::vector<Token> tokens;  // load_sources makes them from each unit's lex; else the composed text is lexed
  {TimedPhase phase{"load"};if (!load_sources(arena, src, path, &tokens)) return false;}
  for(const auto &unit:src->units)if(!profile_destination_disjoint(unit->canonical))return false;
  bool ok=true;if(tokens.empty()){TimedPhase phase{"lex"};ok=lex(arena, src, &tokens);}else lex_check(arena, src, tokens);
  if (ok) {
    const size_t before = src->text.size();
    const char *old_data = src->text.data();
    std::vector<std::pair<int, int>> blanked;
    {TimedPhase phase{"imports"};ok=import_protos(src, opts, tokens, &blanked);}
    if (ok && src->text.size() != before) {
      TimedPhase phase{"lex"};
      // Incrementally lex only the appended proto-generated suffix while preserving
      // already-lexed unit tokens (rebasing their slices into src->text).
      std::vector<Token> kept;
      kept.reserve(tokens.size() + 1024);
      const char *new_data = src->text.data();
      for (Token &t : tokens) {
        if (t.kind == Tok::eof) continue;
        bool drop = false;
        for (const auto &[b, e] : blanked) if (t.loc.offset >= b && t.loc.offset < e) { drop = true; break; }
        if (drop) continue;
        if (t.text.data >= old_data && t.text.data <= old_data + before)
          t.text.data = new_data + (t.text.data - old_data);
        kept.push_back(t);
      }
      int32_t base_lines = 0;
      for (size_t i = 0; i < before; i++) if (new_data[i] == '\n') base_lines++;
      Source gen_src;
      gen_src.path = src->path;
      gen_src.text.assign(new_data + before, src->text.size() - before);
      std::vector<Token> gen_tokens;
      ok = lex(arena, &gen_src, &gen_tokens);
      if (ok) {
        const char *gen_base = gen_src.text.data();
        for (Token &t : gen_tokens) {
          t.loc.line += base_lines;
          t.loc.offset += (int32_t)before;
          if (t.text.data >= gen_base && t.text.data <= gen_base + gen_src.text.size())
            t.text.data = new_data + before + (t.text.data - gen_base);
          kept.push_back(t);
        }
        tokens = std::move(kept);
        lex_check(arena, src, tokens);
      }
    }
  }
  std::vector<bool> dropped;
  if (ok && g_library_checks) {TimedPhase phase{"libraries"};dropped=library_units(src, tokens, opts);drop_library_checks(src, dropped, &tokens);}
  if(!g_semantic.path.empty()) {
    for(const auto &unit:src->units)g_semantic.sources.emplace_back(unit->canonical,unit_text_sha(*unit));
    // No report is written when the complete input graph could not be read
    // and checked for aliases (including failures partway through #load).
    g_semantic.inputs_admitted=ok;
  }
  // In a resident: this compile's skeleton, and a check of the changed bodies
  // alone when only bodies changed since a compile that passed (skeleton.cpp).
  SkeletonNow skeleton;
  SkeletonJob changed_bodies;
  if (ok && serve_request() && !check_cache_disabled() && !parsed && !mutation_lowering && !g_timings.on() && g_semantic.path.empty() && g_evidence.path.empty() && !opts.goals && !opts.lock_syscalls && opts.emit_sandbox_dir.empty() && opts.sandbox_target.empty() && !skeleton_off()) {
    std::string pkg_opts;
    for (const PackageConfig &pc : src->packages) {
      pkg_opts += ";" + pc.name + ":" + (pc.allow_foreign ? "1" : "0") + ":";
      if (pc.has_foreign_symbols) {
        pkg_opts += "[";
        for (size_t si = 0; si < pc.foreign_symbols.size(); si++) {
          if (si > 0) pkg_opts += ",";
          pkg_opts += pc.foreign_symbols[si];
        }
        pkg_opts += "]";
      } else {
        pkg_opts += "*";
      }
    }
    const std::string options = "library=" + std::to_string(library) + " metal=" + std::to_string(opts.metal) + " quantity_device=" + std::to_string(opts.quantity_device) +
                                " freestanding=" + std::to_string(opts.freestanding) + " no_float=" + std::to_string(opts.no_float) +
                                " bpf=" + std::to_string(opts.bpf) +
                                " development=" + std::to_string(opts.development) + " profile=" + std::to_string(opts.profile_identity) +
                                " near=" + std::to_string(capacity_near_percent()) + " library_checks=" + std::to_string(g_library_checks) +
                                " run_checks=" + std::to_string(run_checks) + " pkg_foreign=" + pkg_opts;
    if (skeleton_make(src, tokens, options, &skeleton)) skeleton_start(&changed_bodies, src, tokens, skeleton, opts, library);
  }
  // The changed bodies' errors are the whole check's: report them and stop.
  // The answer is asked for when the tokens have parsed, when the tree is
  // made, and once more before the checker runs (below).
  const bool verify_bodies = getenv("COAX_SKELETON_VERIFY") != nullptr;
  auto report_bodies = [&] {
    for (const auto &e : changed_bodies.errors) error_at(src, e.loc, e.code.c_str(), e.message, e.fix);
    serve_answered();
  };
  // The last time it is asked, before the checker runs, the compile waits up
  // to a tenth of a second for it (COAX_SKELETON_WAIT_MS, at most ten
  // seconds): an answer costs that wait and saves the whole check.
  int bodies_wait_ms = 100;
  if (const char *env = getenv("COAX_SKELETON_WAIT_MS")) bodies_wait_ms = std::max(0, std::min(10000, atoi(env)));
  if (changed_bodies.pid > 0 && !verify_bodies) g_parsed_far_enough = [&] { if (!changed_bodies.answer()) return false; report_bodies(); return true; };
  if (ok) {TimedPhase phase{"parse"};ok=parse(arena, src, tokens, file, opts.development);}
  g_parsed_far_enough = nullptr;
  if (ok && parsed) query_snapshot(parsed, file);
  std::vector<CheckCapture::Error> body_errors;
  if (ok && changed_bodies.answer(verify_bodies ? 60000 : 0)) body_errors = changed_bodies.errors;
  if (ok && body_errors.empty() && changed_bodies.pid > 0 && !verify_bodies)
    g_before_checker = [&] { const bool answered = changed_bodies.answer(bodies_wait_ms); changed_bodies.stop(); if (answered) report_bodies(); return answered; };
  if (ok) {
    check_options(file, opts, library);
    if(!body_errors.empty() && verify_bodies) {
      // The whole check must report exactly these.
      CheckCapture whole;g_check_capture=&whole;check(arena,file,mutation_lowering);g_check_capture=nullptr;
      bool same=whole.errors.size()==body_errors.size();
      for(size_t i=0;same && i<body_errors.size();i++) {
        const auto &a=whole.errors[i],&b=body_errors[i];
        same=a.loc.line==b.loc.line && a.loc.col==b.loc.col && a.loc.offset==b.loc.offset && a.code==b.code && a.message==b.message && a.fix==b.fix;
      }
      if(!same) {fprintf(stderr,"coax: internal error: the changed bodies' check reported %zu error(s) and the whole check %zu, or they differ (COAX_SKELETON_VERIFY)\n",body_errors.size(),whole.errors.size());fflush(stderr);_exit(70);}
    }
    if(!body_errors.empty()) {report_bodies();file->check_input.reset();ok=false;}
    else {TimedPhase phase{"check"};ok=check(arena,file,mutation_lowering);}
    g_before_checker = nullptr;
    changed_bodies.stop();
    if(ok)ok=package_foreign_admit(file);
    if(ok && !opts.goals && !file->has_holes && skeleton.made) {skeleton_passed(&skeleton,tokens,file);serve_keep_passed(tree_path(src->units[0]->canonical),std::make_shared<PassedSkeleton>(std::move(skeleton.skeleton)));}
    if(ok)ok=check_unit_calls(file);
    if(ok)ok=inline_notes(file);
    if(ok)ok=script_profile(file);
    if(ok)ok=lease_admit(file);
    if(ok)ok=linear_admit(file,opts.goals);
    if(ok)ok=contract_admit(file,opts);
    if(ok)ok=trap_elide_admit(file,opts);
    if(ok && !opts.goals && file->has_holes) ok=goals_admit_or_report(src,file,opts,false,nullptr);
    if(ok && !parsed && !opts.goals && (file->has_prove || g_prove_verbose || g_prove_json || !g_prove_only.empty())){
      if (!check_cache_disabled()) { compiler_hash_start(); (void)compiler_hash(); }
      TimedPhase phase{"prove"};
      ok=prove_admit(file,opts,g_prove_only,g_prove_verbose,g_prove_json);
    }
    if(ok){TimedPhase phase{"effect contracts"};ok=effect_contracts(file,opts);}
    if(ok)ok=ref_of_admit(file,opts);
    if(ok)ok=stack_admit(file,opts);
    if(ok)ok=sandbox_admit(file,opts);
    if(ok)record_tree_costs(file);
    // --run-steps overrides the entry file's #run_steps; either replaces the default.
    if(opts.run_steps_given || !file->run_steps) file->run_steps=opts.run_steps;
    if(ok && !parsed && !mutation_lowering && !file->has_holes) cutoff_snapshot_file(file);
    if(ok && !parsed && !file->has_holes) {TimedPhase phase{"evaluate"};g_timings.run_steps=file->run_steps;ok=evaluate(file,file->run_steps,&g_timings.evaluated_steps,&g_timings.traversal_work);g_timings.peak_slots=file->ct_memory->peak_slots;g_timings.peak_containers=file->ct_memory->peak_containers;g_timings.peak_string_bytes=file->ct_memory->string_peak_bytes;}
  }
  if (ok && !parsed && !file->has_holes) {TimedPhase phase{"authority"};if(run_checks && file->authority)ok=authority_checks(src,file,opts,dropped,mutation_lowering,tokens);}
  if (!ok && !g_json_errors) fprintf(stderr, "%d error%s\n", g_error_count, g_error_count == 1 ? "" : "s");
  return ok;
}

static std::string strip_ext(const std::string &p);

static std::string sandbox_stem_for(const char *input, const std::string &out_path) {
  std::string base = !out_path.empty() ? out_path : strip_ext(input ? input : "");
  std::string fname = std::filesystem::path(base).filename().string();
  for (const char *ext : {".coax", ".c", ".o"}) {
    const size_t elen = strlen(ext);
    if (fname.size() > elen && fname.compare(fname.size() - elen, elen, ext) == 0) {
      fname.resize(fname.size() - elen);
      break;
    }
  }
  return fname.empty() ? std::string("program") : fname;
}

static bool compile(const char *path, const EmitOptions &opts, Output what, std::string *text, int library = 0,
                    const std::string *header_path = nullptr, bool verify_stack_bounds = false,
                    const std::string &sandbox_stem = "") {
  Source src;
  Arena arena;
  File file;
  g_library_checks = what == Output::c || what == Output::header || what == Output::none;
  if (g_library_checks && !check_cache_disabled()) compiler_hash_start();
  if (!front_end(path, &src, &arena, &file, opts, library)) return false;
  if (what == Output::declarations || what == Output::modules) {
    LegacySumInventory inventory;
    if (inventory.file(&file)) {
      error_at(&src, inventory.witness, "E0911", "the requested legacy inventory has no tagged-value or switch records");
      return false;
    }
  }
  if (opts.cuda || opts.metal_compute) {file.cuda=opts.cuda;if(!compute_admit(&file,opts.metal_compute)) {if (!g_json_errors) fprintf(stderr, "%d error%s\n", g_error_count, g_error_count == 1 ? "" : "s");return false;}}
  if (opts.bpf) {if(!eff_bpf_admit(&file, opts)) {if (!g_json_errors) fprintf(stderr, "%d error%s\n", g_error_count, g_error_count == 1 ? "" : "s");return false;}}
  else if (opts.freestanding && !eff_freestanding_admit(&file, opts)) {if (!g_json_errors) fprintf(stderr, "%d error%s\n", g_error_count, g_error_count == 1 ? "" : "s");return false;}
  TimedPhase phase{"emit"};
  if(!g_timings.source_map.empty() && !write_file(g_timings.source_map,emit_debug_map(&file))) {fprintf(stderr,"coax: cannot write source map '%s'\n",g_timings.source_map.c_str());return false;}
  for(const ProcDecl *p:file.procs)if(p->origin)g_timings.instances++;
  if (what == Output::c) {
    if (verify_stack_bounds && !stack_bound_verify(&src, &file, opts)) return false;
    *text=emit_c(&file,opts);g_timings.generated_bytes=text->size();g_timings.instance_bytes=g_instance_c_bytes;
  }
  else if (what == Output::none && opts.notes) {
    if (file.checks.count > 0)
      emit_native_check_notes(&file, std::vector<bool>((size_t)file.checks.count, true), TEST_STEPS, false);
    if (!opts.cuda && !opts.metal_compute && !opts.metal) {
      EmitOptions note_opts = opts;
      note_opts.library = true;
      (void)emit_c(&file, note_opts);
    }
  }
  else if (what == Output::goals) {if(!goals_admit_or_report(&src,&file,opts,g_json_errors,text))return false;}
  else if (what == Output::header) *text = emit_header(&file);
  else if (what == Output::layout) *text = layout_report(&file);
  else if (what == Output::declarations) *text = declarations_report(&src, &file);
  else if (what == Output::modules) *text = modules_report(&src, &file, opts);
  else if (what == Output::lowering) *text = lowering_report(&src, &file, opts);
  else if (what == Output::effects) {if(!effects_report(&src,&file,opts,g_lower_proc,text))return false;}
  else if (what == Output::trust) {if(!trust_report(&src,&file,opts,g_lower_proc,compiler_hash(),text))return false;}
  else if (what == Output::stack) {if(!stack_report(&src,&file,opts,g_lower_proc,compiler_hash(),text))return false;}
  else if (what == Output::script || what == Output::script_face) {if(!script_report(&file,what==Output::script_face,text))return false;}
  else if (what == Output::deps) {
    *text="{\"schema_version\":1,\"run_steps\":" + std::to_string(file.run_steps) + ",\"aggregate_slot_limit\":" + std::to_string(CtMemory::max_slots()) + ",\"aggregate_container_limit\":" + std::to_string(CtMemory::max_containers()) + ",\"aggregate_traversal_limit\":" + std::to_string(g_traversal_limit ? g_traversal_limit : CB_traversal_limit()) + ",\"string_live_byte_limit\":" + std::to_string(CB_string_live_limit()) + ",\"string_materialization_work_limit\":" + std::to_string(CB_string_work_limit()) + ",\"sources\":[";
    bool first=true;
    for (const auto &unit:src.units) {*text+=(first?"":",")+json_string(unit->canonical);first=false;}
    *text+="],\"descriptors\":[";first=true;
    for (const auto &name:src.descriptor_inputs) {*text+=(first?"":",")+json_string(name);first=false;}
    *text+="]}\n";
  }
  std::string provenance;
  for (const std::string &line : src.import_provenance) provenance += line + "\n";
  if (what == Output::c || what == Output::header) *text = provenance + *text;
  if (what==Output::c)g_timings.generated_bytes=text->size();
  if(!g_semantic.path.empty() && what!=Output::none)g_semantic.emitted=debug_source_hash(*text);
  TimedLaps header_lap;  // --timings: emit.header, the --header file
  if (header_path) {
    const std::string header_text = provenance + emit_header(&file);
    if (!write_file(*header_path, header_text)) {
      fprintf(stderr, "coax: cannot write '%s'\n", header_path->c_str());
      return false;
    }
    serve_record_header(header_text);
    header_lap.lap("emit.header");
  }
  if (!opts.emit_sandbox_dir.empty()) {
    const std::string stem = sandbox_stem.empty() ? sandbox_stem_for(path, "") : sandbox_stem;
    if (!emit_sandbox_files(&src, &file, opts, stem, compiler_hash())) return false;
  }
  return true;
}

static std::string strip_ext(const std::string &p) {
  size_t slash = p.find_last_of('/');
  size_t dot = p.find_last_of('.');
  if (dot != std::string::npos && (slash == std::string::npos || dot > slash)) return p.substr(0, dot);
  return p;
}

static int build(const char *path, const std::string &exe, const EmitOptions &opts, bool keep_c,
                 const std::string &stem_override = "") {
  for(const auto &name:{exe,exe+".c",exe+".o"})if(!profile_destination_disjoint(name))return 1;
  std::string c;
  const std::string stem = stem_override.empty() ? sandbox_stem_for(path, exe) : stem_override;
  if (!compile(path, opts, Output::c, &c, opts.library ? 1 : 0, nullptr, true, stem)) return 1;
  std::string c_path = exe + ".c";
  if (!write_file(c_path, c)) {
    fprintf(stderr, "coax: cannot write '%s'\n", c_path.c_str());
    return 1;
  }
  const char *cc = getenv("COAX_CC");
  std::vector<std::string> args = {cc && *cc ? cc : "cc", "-std=c11", "-w", "-O"+std::to_string(opts.optimization)};
  if (opts.debug_info) args.push_back("-g");
  args.push_back("-ffp-contract=off");
  // Apple clang at -O1 and above fuses sin(x) and cos(x) of one argument into
  // __sincos_stret, which rounds some results differently from sin and cos,
  // so a release build printed other digits than a debug one (#12912).
  const bool need_pthread = !opts.freestanding && !opts.bpf && c.find("COAX_USES_PARALLEL_FOR") != std::string::npos;
  if (need_pthread) args.push_back("-pthread");
  args.insert(args.end(),{"-fno-builtin-sin","-fno-builtin-cos"});
  std::string object=opts.library?exe:exe+".o";
  args.insert(args.end(),{"-c","-o",object,c_path});
  int rc;
  {TimedPhase phase{"native_compile"};rc=run_process(args,&g_semantic.native_invoked);}
  if(rc==0 && !opts.library) {
    std::vector<std::string> link={cc&&*cc?cc:"cc",object,"-o",exe,"-lm"};
    if(need_pthread) link.push_back("-pthread");
    if(opts.debug_info) link.push_back("-g");
    TimedPhase phase{"link"};rc=run_process(link);
  }
  // Darwin's debug map references the object. Keep it for source debugging.
  if(!opts.library && !opts.debug_info)unlink(object.c_str());
  if (!keep_c) unlink(c_path.c_str());
  if (rc != 0) {
    fprintf(stderr, "coax: the C compiler failed on generated code (exit %d); this is a coax bug\n", rc);
    return 1;
  }
  if(!g_semantic.path.empty()) {
    g_semantic.artifact=profile_file_hash(exe);
    if(g_semantic.artifact.empty()){fprintf(stderr,"coax: cannot hash native artifact '%s'\n",exe.c_str());return 1;}
  }
  return 0;
}

static std::string dca_str(coax_string s) { return s.count > 0 ? std::string(s.data, (size_t)s.count) : std::string(); }

static int usage() {
  const coax_string u = DCA_usage();
  if (u.count > 0) fwrite(u.data, 1, (size_t)u.count, stderr);
  return 2;
}

static int explain(const coax_t_DCA_Parsed &p) {
  const coax_string cv = p.has_explain_code ? p.explain_code : coax_string{"", 0};
  for (size_t cap = 131072;; cap *= 2) {
    std::vector<uint8_t> buf(cap);
    const auto r = DRE_explain_render(p.explain_all, p.explain_markdown, cv, {buf.data(), (int64_t)cap});
    if (r.status == -1) continue;
    if (r.status == 2) return usage();
    if (r.status == 1) { fprintf(stderr, "coax: no error code '%.*s'\n", (int)cv.count, cv.data ? cv.data : ""); return 1; }
    if (r.written > 0) fwrite(buf.data(), 1, (size_t)r.written, stdout);
    return 0;
  }
}

// The compiler's own sources in a checkout: every regular file under
// coax/src, coax/bootstrap, coax/lib/compiler and coax/lib/proto, hashed as
// sorted (path relative to coax/, content hash) pairs. coax/build.sh writes
// this digest to coax/bin/source-digest when it installs a compiler, so a
// failing command can tell the compiler is older than its checkout. Empty when
// the tree has no compiler sources or the build has no hash (stage0).
static std::string compiler_source_digest(const std::string &root) {
  namespace fs = std::filesystem;
  std::error_code ec;
  const fs::path coax = fs::path(root) / "coax";
  std::vector<std::string> files;
  for (const char *dir : {"src", "bootstrap", "lib/compiler", "lib/proto"}) {
    const fs::path base = coax / dir;
    if (!fs::is_directory(base, ec)) return "";
    for (fs::recursive_directory_iterator it(base, ec), end; !ec && it != end; it.increment(ec))
      if (it->is_regular_file(ec)) files.push_back(fs::relative(it->path(), coax, ec).generic_string());
    if (ec) return "";
  }
  std::sort(files.begin(), files.end());
  std::string listing = "coax-source-digest-v1";
  listing.push_back('\0');
  for (const std::string &name : files) {
    std::string hash = profile_file_hash((coax / name).string());
    if (hash.empty()) return "";
    listing += name;
    listing.push_back('\0');
    listing += hash;
    listing.push_back('\0');
  }
  return debug_source_hash(listing);
}

static std::string executable_path() {
  if (!serve_executable().empty()) return serve_executable();  // a resident's request: the client's path to the same bytes
  char self[4096];
#ifdef __APPLE__
  uint32_t size = sizeof self;
  if (_NSGetExecutablePath(self, &size) != 0) return "";
#else
  ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
  if (n <= 0) return "";
  self[n] = 0;
#endif
  std::error_code ec;
  auto path = std::filesystem::weakly_canonical(self, ec);
  return ec ? std::string(self) : path.string();
}

// coax vocab NAME...: what a library procedure, type, keyword, diagnostic or
// foreign spelling is. The lookup is a Coax tool (coax/web/vocab.coax); this
// runs it through coax/web/tool.sh of the checkout whose coax/bin holds this
// compiler.
static int vocab_command(int argc, char **argv) {
  if (argc < 3) return usage();
  const std::string self = executable_path();
  const std::filesystem::path tool = std::filesystem::path(self).parent_path().parent_path() / "web" / "tool.sh";
  std::error_code ec;
  if (self.empty() || !std::filesystem::exists(tool, ec)) {
    fprintf(stderr, "coax vocab: no coax/web/tool.sh beside this compiler; in a checkout run coax/web/tool.sh vocab NAME\n");
    return 2;
  }
  std::vector<std::string> args = {tool.string(), "vocab"};
  for (int i = 2; i < argc; i++) args.push_back(argv[i]);
  std::vector<char *> av;
  for (std::string &a : args) av.push_back(a.data());
  av.push_back(nullptr);
  execv(av[0], av.data());
  fprintf(stderr, "coax vocab: cannot run %s: %s\n", av[0], strerror(errno));
  return 2;
}

struct QueryRequest {
  std::string form, name;
  bool json = false, fresh = false;
};
struct QueryParsed {
  struct Node { std::string ident; std::vector<const Expr *> kids; };
  std::map<const Expr *, Node> nodes;
  void expr(const Expr *e) {
    if (!e || nodes.count(e)) return;
    Node &n = nodes[e];
    if (e->kind == ExprKind::ident) n.ident = to_std(e->text);
    for (const Expr *k : {e->lhs, e->rhs, e->third}) if (k) n.kids.push_back(k);
    for (const Expr *k : e->args) n.kids.push_back(k);
    for (const FieldInit &f : e->fields) if (f.value) n.kids.push_back(f.value);
    for (const Expr *k : std::vector<const Expr *>(n.kids)) expr(k);
    type(e->type_expr);
  }
  void type(const TypeExpr *t) { for (; t; t = t->elem) expr(t->length); }
  void stmt(const Stmt *s) {
    if (!s) return;
    expr(s->expr); expr(s->expr2); expr(s->target);
    type(s->type_expr);
    for (const Stmt *b : s->body) stmt(b);
    stmt(s->then_); stmt(s->else_);
  }
  void proc(const ProcDecl *p) {
    for (const Param &x : p->params) type(x.type_expr);
    type(p->ret_expr);
    stmt(p->body);
  }
  void file(const File *f) {
    for (const StructDecl *d : f->structs) for (const Field &x : d->fields) { type(x.type_expr); expr(x.init); }
    for (const StructDecl *d : f->generic_structs) for (const Field &x : d->fields) { type(x.type_expr); expr(x.init); }
    for (const EnumDecl *d : f->enums) for (const EnumMember &m : d->members) expr(m.value);
    for (const ConstDecl *d : f->constants) expr(d->expr);
    for (const ProcDecl *d : f->procs) proc(d);
    for (const ProcDecl *d : f->generics) proc(d);
    for (const CheckDecl *c : f->checks) if (c->proc) proc(c->proc);
    for (const Expr *a : f->assertions) expr(a);
  }
};
static void query_snapshot(QueryParsed *parsed, const File *file) { parsed->file(file); }

#ifdef COAX_BOOTSTRAP_IMPORTER
static int compat_command(int, char **) {
  fprintf(stderr, "coax: compat is unavailable in the bootstrap compiler\n");
  return 1;
}
static int query_command(const char *, const EmitOptions &, QueryRequest) {
  fprintf(stderr, "coax: query needs the final compiler, which can hash itself; build-only stage0 cannot\n");
  return 1;
}
#else
struct CompatSurface {
  std::vector<uint8_t> arena;
  std::vector<coax_t_KC_Row> rows;
  coax_rv_t_KC_Row view() const { return {rows.data(), (int64_t)rows.size()}; }
};
static void marshal_drc_val_into(const Value &v, int64_t slot, std::vector<coax_t_DRC_Val> *vals, std::vector<std::string> *strs) {
  Type t = v.type;
  if (!t || !t->ck_id) { (*vals)[(size_t)slot].invalid = true; return; }
  if (t->physical) {
    if (!v.agg || v.agg->empty()) { (*vals)[(size_t)slot] = {t->ck_id, 0, 0, {nullptr, 0}, -1, 1, true}; return; }
    const int64_t cs = (int64_t)vals->size();
    vals->push_back({});
    marshal_drc_val_into((*v.agg)[0], cs, vals, strs);
    (*vals)[(size_t)slot] = {t->ck_id, 0, 0, {nullptr, 0}, cs, 1, false};
    return;
  }
  uint64_t bits = v.bits;
  coax_string sv{nullptr, 0};
  int64_t cs = 0, cc = 0;
  bool inv = false;
  switch (t->kind) {
    case TypeKind::integer: case TypeKind::enum_: case TypeKind::bool_: case TypeKind::view: case TypeKind::void_: break;
    case TypeKind::floating: {
      bits = 0;
      if (t->bits == 32) { float f = (float)v.f; uint32_t w = 0; memcpy(&w, &f, 4); bits = w; }
      else memcpy(&bits, &v.f, 8);
      break;
    }
    case TypeKind::string_: {
      strs->emplace_back(v.s.count ? v.s.data : "", (size_t)v.s.count);
      sv = {strs->back().data(), (int64_t)strs->back().size()};
      break;
    }
    case TypeKind::struct_: {
      const int32_t fc = (t->struct_decl && v.agg) ? t->struct_decl->fields.count : 0;
      cs = (int64_t)vals->size(); cc = fc;
      vals->resize((size_t)(cs + cc));
      for (int32_t i = 0; i < fc; i++) marshal_drc_val_into((*v.agg)[(size_t)i], cs + i, vals, strs);
      break;
    }
    case TypeKind::array: {
      const size_t ac = v.agg ? v.agg->size() : 0;
      cs = (int64_t)vals->size(); cc = (int64_t)ac;
      vals->resize((size_t)cs + ac);
      for (size_t i = 0; i < ac; i++) marshal_drc_val_into((*v.agg)[i], cs + (int64_t)i, vals, strs);
      break;
    }
    case TypeKind::union_: case TypeKind::result: case TypeKind::optional: {
      if (v.agg && !v.agg->empty()) {
        cs = (int64_t)vals->size(); cc = 1;
        vals->push_back({});
        marshal_drc_val_into((*v.agg)[0], cs, vals, strs);
      }
      break;
    }
    default: inv = true; break;
  }
  (*vals)[(size_t)slot] = {t->ck_id, bits, (int64_t)v.sum_tag, sv, cs, cc, inv};
}
static bool surface_load(const char *path, const EmitOptions &opts, CompatSurface *surf, bool require_declarations = true) {
  std::ifstream in(path, std::ios::binary);
  if (!in) { fprintf(stderr, "coax compat: cannot read '%s'\n", path); return false; }
  std::string raw((std::istreambuf_iterator<char>(in)), {});
  if (DRC_is_manifest({raw.data(), (int64_t)raw.size()})) {
    for (size_t acap = std::max<size_t>(1024, raw.size() + 64), rcap = 256;; acap *= 2, rcap *= 2) {
      surf->arena.resize(acap);
      surf->rows.resize(rcap);
      const auto mr = DRC_parse_manifest({raw.data(), (int64_t)raw.size()}, {surf->arena.data(), (int64_t)acap}, {surf->rows.data(), (int64_t)rcap});
      if (mr.overflow) continue;
      if (!mr.ok) return false;
      surf->rows.resize((size_t)mr.row_count);
      return true;
    }
  }
  struct Restore { bool v; ~Restore() { g_require_effect_declarations = v; } } restore{g_require_effect_declarations};
  g_require_effect_declarations = require_declarations;
  Source src; Arena arena; File file;
  if (!front_end(path, &src, &arena, &file, opts, 1, false)) return false;
  const std::string canon = std::filesystem::weakly_canonical(path).string();
  int64_t entry_u = -1;
  for (size_t u = 0; u < src.units.size(); u++) if (src.units[u]->canonical == canon) entry_u = (int64_t)u;
  PassInput pin; PassFacts facts;
  if (entry_u < 0 || !build_pass_input(&file, false, &pin) || !collect_pass_facts(&file, pin, true, &facts)) return false;
  std::vector<int64_t> estart(src.units.size()), ecount(src.units.size());
  std::vector<coax_string> enames;
  for (size_t u = 0; u < src.units.size(); u++) {
    estart[u] = (int64_t)enames.size();
    ecount[u] = (int64_t)src.units[u]->exports.size();
    for (const auto &e : src.units[u]->exports) enames.push_back({e.name.data(), (int64_t)e.name.size()});
  }
  std::vector<int64_t> gs_ids, s_ids, e_ids, u_ids, pr_ids, gp_ids;
  for (const auto *d : file.generic_structs) gs_ids.push_back(d->ck_id);
  for (const auto *d : file.structs) if (!is_builtin_meta_struct(d)) s_ids.push_back(d->ck_id);
  for (const auto *d : file.enums) e_ids.push_back(d->ck_id);
  for (const auto *d : file.unions) u_ids.push_back(d->ck_id);
  for (const auto *d : file.procs) pr_ids.push_back(d->ck_id);
  for (const auto *d : file.generics) gp_ids.push_back(d->ck_id);
  std::vector<int64_t> efp_ids(facts.procs.size());
  std::unique_ptr<bool[]> efp_tx(new bool[std::max<size_t>(1, facts.procs.size())]);
  for (size_t i = 0; i < facts.procs.size(); i++) { efp_ids[i] = facts.procs[i].proc_id; efp_tx[i] = facts.procs[i].is_tx; }
  std::vector<coax_t_DRC_FieldDefault> defs;
  std::vector<coax_t_DRC_Val> vals;
  std::vector<std::string> vstrs;
  vstrs.reserve(256);
  for (const StructDecl *d : file.structs) {
    int64_t fcur = pin.nodes.data[d->ck_id].head;
    for (int32_t fi = 0; fi < d->fields.count && fcur > 0; fi++, fcur = pin.nodes.data[fcur].next) {
      const Expr *ie = d->fields[fi].init;
      if (!ie) continue;
      Value v; v.type = ie->type; bool ok_v = true;
      if (ie->kind == ExprKind::ct_value) v = *ie->ct;
      else if (ie->kind == ExprKind::int_lit || ie->kind == ExprKind::bool_lit || ie->kind == ExprKind::enum_value) v.bits = ie->int_value;
      else if (ie->kind == ExprKind::float_lit) v.f = ie->float_value;
      else if (ie->kind == ExprKind::string_lit) v.s = ie->text;
      else ok_v = false;
      if (!ok_v) { defs.push_back({fcur, -1}); continue; }
      const int64_t vr = (int64_t)vals.size();
      vals.push_back({});
      marshal_drc_val_into(v, vr, &vals, &vstrs);
      defs.push_back({fcur, vr});
    }
  }
  const size_t tc = (size_t)pin.types.count, nc = (size_t)pin.nodes.count, pc = std::max<size_t>(1, facts.procs.size());
  std::vector<uint8_t> tstate(tc * 3 + 3), ebuf(512);
  std::vector<int64_t> trow(tc + 1), n2p(nc + 1), bp(pc), bv(pc), bq(pc);
  std::vector<coax_t_EC_Procedure> ecp(pc);
  std::vector<coax_t_EC_Edge> ece(std::max<size_t>(1, (size_t)facts.counts.edge_count));
  std::vector<coax_t_EC_Site> ecs(std::max<size_t>(1, (size_t)facts.counts.site_count));
  for (size_t acap = 16384, rcap = 256;; acap *= 2, rcap *= 2, ebuf.resize(ebuf.size() * 2)) {
    surf->arena.resize(acap);
    surf->rows.resize(rcap);
    const auto cr = DRC_collect_surface(pin.types, pin.nodes, {pin.units.data(), (int64_t)pin.units.size()}, entry_u,
        {estart.data(), (int64_t)estart.size()}, {ecount.data(), (int64_t)ecount.size()}, {enames.data(), (int64_t)enames.size()},
        {gs_ids.data(), (int64_t)gs_ids.size()}, {s_ids.data(), (int64_t)s_ids.size()}, {e_ids.data(), (int64_t)e_ids.size()},
        {u_ids.data(), (int64_t)u_ids.size()}, {pr_ids.data(), (int64_t)pr_ids.size()}, {gp_ids.data(), (int64_t)gp_ids.size()},
        {efp_ids.data(), (int64_t)facts.procs.size()}, {efp_tx.get(), (int64_t)facts.procs.size()},
        {facts.edges.data(), facts.counts.edge_count}, {facts.sites.data(), facts.counts.site_count}, opts.wrapping,
        {defs.data(), (int64_t)defs.size()}, {vals.data(), (int64_t)vals.size()},
        {tstate.data(), (int64_t)tstate.size()}, {trow.data(), (int64_t)trow.size()}, {n2p.data(), (int64_t)n2p.size()},
        {ecp.data(), (int64_t)facts.procs.size()}, {ece.data(), facts.counts.edge_count}, {ecs.data(), facts.counts.site_count},
        {bp.data(), (int64_t)pc}, {bv.data(), (int64_t)pc}, {bq.data(), (int64_t)pc},
        {surf->arena.data(), (int64_t)acap}, {surf->rows.data(), (int64_t)rcap}, {ebuf.data(), (int64_t)ebuf.size()});
    if (cr.overflow) continue;
    if (cr.err_len > 0) fwrite(ebuf.data(), 1, (size_t)cr.err_len, stderr);
    if (!cr.ok) return false;
    surf->rows.resize((size_t)cr.row_count);
    return KC_valid(surf->view());
  }
}
static int compat_command(int argc, char **argv) {
  std::vector<coax_string> args;
  for (int i = 2; i < argc; i++) args.push_back({argv[i], (int64_t)strlen(argv[i])});
  const auto a = DRC_parse_args({args.data(), (int64_t)args.size()});
  if (!a.valid) {
    fprintf(stderr, "usage: coax compat OLD NEW [--baseline BASE]\n       coax compat --emit MODULE.coax\n");
    return 1;
  }
  EmitOptions opts;
  CompatSurface old_s, fresh_s, base_s;
  if (a.emit) {
    if (!surface_load(argv[2 + a.first_arg], opts, &fresh_s, !a.legacy)) { fprintf(stderr, "coax compat: invalid surface\n"); return 1; }
    for (size_t cap = 4096;; cap *= 2) {
      std::vector<uint8_t> out(cap);
      const auto rr = DRC_render_manifest(fresh_s.view(), {out.data(), (int64_t)cap});
      if (!rr.overflow) { fwrite(out.data(), 1, (size_t)rr.written, stdout); return 0; }
    }
  }
  if (!surface_load(argv[2 + a.first_arg], opts, &old_s, false) || !surface_load(argv[2 + a.second_arg], opts, &fresh_s, true) ||
      (a.has_baseline && !surface_load(argv[2 + a.base_arg], opts, &base_s, false))) {
    fprintf(stderr, "coax compat: invalid or incomplete surface\n");
    return 1;
  }
  for (size_t ocap = 256, ecap = 4096;; ocap *= 2, ecap *= 2) {
    std::vector<uint8_t> obuf(ocap), ebuf(ecap);
    const auto cr = DRC_compare(old_s.view(), fresh_s.view(), base_s.view(), a.has_baseline, {obuf.data(), (int64_t)ocap}, {ebuf.data(), (int64_t)ecap});
    if (cr.overflow) continue;
    if (cr.err_len > 0) fwrite(ebuf.data(), 1, (size_t)cr.err_len, stderr);
    if (cr.out_len > 0) fwrite(obuf.data(), 1, (size_t)cr.out_len, stdout);
    return cr.compatible ? 0 : 1;
  }
}
static std::string query_cache_dir() {
  const char *dir = getenv("COAX_QUERY_CACHE");
  if (dir && *dir) return dir;
  const char *home = getenv("HOME");
  return std::string(home && *home ? home : "/tmp") + "/.cache/coax-query";
}

// coax query FILE defines NAME | uses NAME | exports [MODULE] [--json] [--fresh]
static int query_command(const char *input, const EmitOptions &opts, QueryRequest request) {
  namespace fs = std::filesystem;
  const std::string compiler = profile_file_hash(executable_path());
  if (compiler.empty()) {
    fprintf(stderr, "coax: query needs the final compiler, which can hash itself; build-only stage0 cannot\n");
    return 1;
  }
  std::error_code ec;
  const fs::path entry_p = fs::canonical(input, ec);
  if (ec) {
    fprintf(stderr, "coax: query: cannot read '%s'\n", input);
    return 1;
  }
  const std::string entry = entry_p.string();
  const std::string dir = query_cache_dir();
  const std::string cache = dir + "/" + debug_source_hash(entry) + ".index";
  std::vector<uint8_t> q_arena;
  std::vector<coax_t_DRQ_Unit> q_units;
  std::vector<coax_t_DRQ_Desc> q_descs;
  std::vector<coax_t_DRQ_Decl> q_decls;
  std::vector<coax_t_DRQ_Ref> q_refs;
  Source cold_src;
  Arena cold_arena;
  File cold_file;
  std::vector<std::string> abs_owned, dshas;
  std::string text;
  bool warm = false;
  if (!request.fresh && read_record(cache, &text)) {
    for (size_t acap = std::max<size_t>(4096, text.size() + 64), ucap = 32, dscap = 16, dcap = 256, rcap = 512;;
         acap *= 2, ucap *= 2, dscap *= 2, dcap *= 2, rcap *= 2) {
      q_arena.resize(acap); q_units.resize(ucap); q_descs.resize(dscap); q_decls.resize(dcap); q_refs.resize(rcap);
      const auto pr = DRQ_parse_index({text.data(), (int64_t)text.size()}, {q_arena.data(), (int64_t)acap},
                                      {q_units.data(), (int64_t)ucap}, {q_descs.data(), (int64_t)dscap},
                                      {q_decls.data(), (int64_t)dcap}, {q_refs.data(), (int64_t)rcap});
      if (pr.overflow) continue;
      if (pr.ok && DRQ_index_meta_ok(pr.compiler, pr.entry, pr.profile, pr.library, pr.unit_count,
                                     {compiler.data(), (int64_t)compiler.size()}, {entry.data(), (int64_t)entry.size()},
                                     opts.profile_identity, opts.library)) {
        q_units.resize((size_t)pr.unit_count); q_descs.resize((size_t)pr.desc_count);
        q_decls.resize((size_t)pr.decl_count); q_refs.resize((size_t)pr.ref_count);
        warm = true;
        for (const auto &u : q_units) {
          std::error_code uec;
          const std::string up(u.path.data ? u.path.data : "", (size_t)u.path.count);
          const std::string uc(u.canonical.data ? u.canonical.data : "", (size_t)u.canonical.count);
          const std::string us(u.sha256.data ? u.sha256.data : "", (size_t)u.sha256.count);
          const auto now_c = fs::canonical(up, uec);
          if (uec || now_c.string() != uc || profile_file_hash(uc) != us) { warm = false; break; }
        }
        for (const auto &ds : q_descs) {
          if (!warm) break;
          const std::string dp(ds.path.data ? ds.path.data : "", (size_t)ds.path.count);
          const std::string dh(ds.sha256.data ? ds.sha256.data : "", (size_t)ds.sha256.count);
          if (dh.empty() || profile_file_hash(dp) != dh) warm = false;
        }
      }
      break;
    }
  }
  if (!warm) {
    Source &src = cold_src; Arena &arena = cold_arena; File &file = cold_file; QueryParsed parsed;
    if (!front_end(input, &src, &arena, &file, opts, opts.library ? 1 : 2, false, false, &parsed)) return 1;
    LegacySumInventory inventory;
    if (inventory.file(&file)) {
      error_at(&src, inventory.witness, "E0911", "coax.query.v1 has no tagged-value or switch inventory; no index was published");
      return 1;
    }
    const auto types = file_ag_types(&file);
    const auto nodes = file_ag_nodes(&file);
    const size_t uc = src.units.size(), nc = (size_t)nodes.count;
    std::vector<coax_t_AG_Unit> ag_units(uc);
    std::vector<int64_t> first_lines(uc), estart(uc), ecount(uc);
    abs_owned.resize(uc);
    std::vector<coax_string> utexts(uc), uabs(uc), enames;
    std::unique_ptr<bool[]> uclaims(new bool[std::max<size_t>(1, uc)]);
    for (size_t u = 0; u < uc; u++) {
      const SourceUnit &su = *src.units[u];
      std::error_code aec;
      auto ap = fs::absolute(su.path, aec);
      abs_owned[u] = aec ? su.path : ap.lexically_normal().string();
      coax_t_AG_Unit au{};
      au.path = {su.path.data(), (int64_t)su.path.size()};
      au.canonical = {su.canonical.data(), (int64_t)su.canonical.size()};
      au.module_name = {su.module.data(), (int64_t)su.module.size()};
      au.begin = su.begin;
      au.end_offset = su.end;
      au.authority = su.authority;
      au.check_unit = su.check_unit;
      ag_units[u] = au;
      first_lines[u] = su.first_line;
      utexts[u] = {su.text.data(), (int64_t)su.text.size()};
      uabs[u] = {abs_owned[u].data(), (int64_t)abs_owned[u].size()};
      uclaims[u] = su.claims;
      estart[u] = (int64_t)enames.size();
      ecount[u] = (int64_t)su.exports.size();
      for (const auto &e : su.exports) enames.push_back({e.name.data(), (int64_t)e.name.size()});
    }
    std::vector<coax_t_DRQ_Gen> gens(src.generated.size());
    for (size_t i = 0; i < src.generated.size(); i++) {
      const auto &g = src.generated[i];
      gens[i] = {g.start, g.end, {g.directive.line, g.directive.col, g.directive.offset}};
    }
    std::vector<int64_t> gs_ids, s_ids, e_ids, c_ids, pr_ids, gp_ids, chk_ids, ast_ids;
    for (const auto *d : file.generic_structs) gs_ids.push_back(d->ck_id);
    for (const auto *d : file.structs) if (!is_builtin_meta_struct(d)) s_ids.push_back(d->ck_id);
    for (const auto *d : file.enums) e_ids.push_back(d->ck_id);
    for (const auto *d : file.constants) c_ids.push_back(d->ck_id);
    for (const auto *d : file.procs) pr_ids.push_back(d->ck_id);
    for (const auto *d : file.generics) gp_ids.push_back(d->ck_id);
    for (const auto *c : file.checks) if (c->proc) chk_ids.push_back(c->ck_id);
    for (const auto *a : file.assertions) ast_ids.push_back(a->ck_id);
    std::vector<coax_string> pident(nc, {nullptr, 0});
    std::vector<int64_t> pkstart(nc, 0), pkcount(nc, 0), pkids;
    for (const auto &[e, pn] : parsed.nodes) {
      if (e->ck_id <= 0 || (size_t)e->ck_id >= nc) continue;
      const size_t id = (size_t)e->ck_id;
      pident[id] = {pn.ident.data(), (int64_t)pn.ident.size()};
      pkstart[id] = (int64_t)pkids.size();
      for (const Expr *k : pn.kids) if (k && k->ck_id > 0 && (size_t)k->ck_id < nc) pkids.push_back(k->ck_id);
      pkcount[id] = (int64_t)pkids.size() - pkstart[id];
    }
    const size_t dmax = gs_ids.size() + s_ids.size() + e_ids.size() + c_ids.size() + pr_ids.size() + gp_ids.size() + 8;
    const size_t dht_cap = std::max<size_t>(64, dmax * 4), cht_cap = std::max<size_t>(64, c_ids.size() * 2 + 8);
    q_units.resize(std::max<size_t>(1, uc));
    q_decls.resize(dmax);
    std::vector<int64_t> dht_k(dht_cap), dht_v(dht_cap), cht_h(cht_cap), cnxt(std::max<size_t>(1, c_ids.size())), estmp(std::max<size_t>(1, nc));
    std::vector<int64_t> sints(dmax * 2 + 4);
    std::vector<coax_t_DRQ_Decl> stdc(dmax);
    for (size_t rcap = 1024, ocap = std::max<size_t>(128, dmax * 4), acap = 32768;; rcap *= 2, ocap *= 2, acap *= 2) {
      q_refs.resize(rcap); q_arena.resize(acap);
      std::vector<coax_string> onames(ocap), sfroms(rcap * 4);
      std::vector<int64_t> oids(ocap), soffs(rcap * 4), stos(rcap * 4);
      const auto br = DRQ_build_index(types, nodes, {ag_units.data(), (int64_t)uc}, {first_lines.data(), (int64_t)uc},
          {utexts.data(), (int64_t)uc}, {uabs.data(), (int64_t)uc}, {uclaims.get(), (int64_t)uc},
          {estart.data(), (int64_t)uc}, {ecount.data(), (int64_t)uc}, {enames.data(), (int64_t)enames.size()}, {gens.data(), (int64_t)gens.size()},
          {gs_ids.data(), (int64_t)gs_ids.size()}, {s_ids.data(), (int64_t)s_ids.size()}, {e_ids.data(), (int64_t)e_ids.size()},
          {c_ids.data(), (int64_t)c_ids.size()}, {pr_ids.data(), (int64_t)pr_ids.size()}, {gp_ids.data(), (int64_t)gp_ids.size()},
          {chk_ids.data(), (int64_t)chk_ids.size()}, {ast_ids.data(), (int64_t)ast_ids.size()},
          {pident.data(), (int64_t)nc}, {pkstart.data(), (int64_t)nc}, {pkcount.data(), (int64_t)nc}, {pkids.data(), (int64_t)pkids.size()},
          {q_units.data(), (int64_t)uc}, {q_decls.data(), (int64_t)dmax}, {q_refs.data(), (int64_t)rcap},
          {dht_k.data(), (int64_t)dht_cap}, {dht_v.data(), (int64_t)dht_cap}, {cht_h.data(), (int64_t)cht_cap}, {cnxt.data(), (int64_t)cnxt.size()},
          {onames.data(), (int64_t)ocap}, {oids.data(), (int64_t)ocap}, {estmp.data(), (int64_t)estmp.size()},
          {soffs.data(), (int64_t)soffs.size()}, {stos.data(), (int64_t)stos.size()}, {sfroms.data(), (int64_t)sfroms.size()},
          {sints.data(), (int64_t)sints.size()}, {stdc.data(), (int64_t)dmax}, {q_arena.data(), (int64_t)acap});
      if (br.overflow) continue;
      q_units.resize(uc); q_decls.resize((size_t)br.decl_count); q_refs.resize((size_t)br.ref_count);
      break;
    }
    dshas.resize(src.descriptor_inputs.size());
    q_descs.resize(src.descriptor_inputs.size());
    for (size_t i = 0; i < src.descriptor_inputs.size(); i++) {
      std::string bytes;
      dshas[i] = read_record(src.descriptor_inputs[i], &bytes) ? debug_source_hash(bytes) : "";
      q_descs[i] = {{src.descriptor_inputs[i].data(), (int64_t)src.descriptor_inputs[i].size()}, {dshas[i].data(), (int64_t)dshas[i].size()}};
    }
    fs::create_directories(dir, ec);
    if (!ec) {
      for (size_t scap = 16384;; scap *= 2) {
        std::vector<uint8_t> sbuf(scap);
        const auto sr = DRQ_serialize_index({compiler.data(), (int64_t)compiler.size()}, {entry.data(), (int64_t)entry.size()},
                                            opts.profile_identity, opts.library, {q_units.data(), (int64_t)q_units.size()},
                                            {q_descs.data(), (int64_t)q_descs.size()}, {q_decls.data(), (int64_t)q_decls.size()},
                                            {q_refs.data(), (int64_t)q_refs.size()}, {sbuf.data(), (int64_t)scap});
        if (sr.overflow) continue;
        if (sr.ok) {
          const std::string temp = cache + "." + std::to_string(getpid()) + ".tmp";
          if (write_file(temp, std::string((const char *)sbuf.data(), (size_t)sr.written))) {
            if (rename(temp.c_str(), cache.c_str()) != 0) unlink(temp.c_str());
          }
        }
        break;
      }
    }
  }
  std::error_code cec;
  const auto cwd_p = fs::current_path(cec);
  const std::string cwd = cec ? "" : cwd_p.string();
  std::vector<uint8_t> wflags(std::max<size_t>(1, q_decls.size()));
  for (size_t ocap = 8192, ecap = 512;; ocap *= 2, ecap *= 2) {
    std::vector<uint8_t> obuf(ocap), ebuf(ecap);
    const auto ar = DRQ_answer({entry.data(), (int64_t)entry.size()}, {cwd.data(), (int64_t)cwd.size()},
                               {q_units.data(), (int64_t)q_units.size()}, {q_decls.data(), (int64_t)q_decls.size()},
                               {q_refs.data(), (int64_t)q_refs.size()}, {request.form.data(), (int64_t)request.form.size()},
                               {request.name.data(), (int64_t)request.name.size()}, request.json,
                               {wflags.data(), (int64_t)wflags.size()}, {obuf.data(), (int64_t)ocap}, {ebuf.data(), (int64_t)ecap});
    if (ar.overflow) continue;
    if (!ar.ok) {
      if (ar.err_len > 0) fwrite(ebuf.data(), 1, (size_t)ar.err_len, stderr);
      return 1;
    }
    if (ar.written > 0) fwrite(obuf.data(), 1, (size_t)ar.written, stdout);
    return 0;
  }
}
#endif

// After a failed command: when this compiler sits at ROOT/coax/bin/coax with
// the digest coax/build.sh wrote, and ROOT's compiler sources no longer match
// it, say so and name the rebuild. Nothing runs when the command succeeds.
static void report_stale_compiler() {
  namespace fs = std::filesystem;
  const fs::path exe = executable_path();
  if (exe.empty() || exe.parent_path().filename() != "bin" || exe.parent_path().parent_path().filename() != "coax") return;
  std::string recorded;
  if (!read_record((exe.parent_path() / "source-digest").string(), &recorded)) return;
  while (!recorded.empty() && (recorded.back() == '\n' || recorded.back() == '\r')) recorded.pop_back();
  const fs::path root = exe.parent_path().parent_path().parent_path();
  const std::string now = compiler_source_digest(root.string());
  if (recorded.empty() || now.empty() || now == recorded) return;
  if (g_diagnostics_json) {
    diagnostic_json("note", "", "this compiler is out of date: " + root.string() + "/coax has different compiler sources than the ones it was built from, so the errors above may come from the old compiler",
                    "null", "", "[{\"message\":" + json_string("rebuild it with " + root.string() + "/coax/build.sh, then run the command again") + ",\"edits\":[]}]");
    return;
  }
  fprintf(stderr,
          "coax: this compiler is out of date: %s/coax has different compiler sources than the ones it was built from,\n"
          "  so the errors above may come from the old compiler. Rebuild it, then run the command again:\n"
          "  %s/coax/build.sh\n",
          root.string().c_str(), root.string().c_str());
}

#ifndef COAX_BOOTSTRAP_IMPORTER
namespace ctir_tv {
struct CtirBuf {
  std::vector<coax_t_CTIR_Proc> p; std::vector<coax_t_CTIR_Inst> i; std::vector<coax_t_CTIR_TypeTag> r; std::vector<coax_t_CTIR_MemSlot> m; std::vector<int64_t> c; coax_t_CTIR_BuildState st{};
  CtirBuf() : p(128), i(4096), r(4096), m(128), c(1024) {}
  coax_t_CTIR_Builder b() { return {{p.data(), 128}, {i.data(), 4096}, {r.data(), 4096}, {m.data(), 128}, {c.data(), 1024}, {&st, 1}}; }
};
struct DynSb {
  std::vector<uint8_t> buf; int64_t pos = 0; explicit DynSb(size_t n = 4096) : buf(n) {}
  coax_t_CTET_StrBuf sb() { return {{buf.data(), (int64_t)buf.size()}, {&pos, 1}}; } coax_string view() { return CTET_sb_view(sb()); }
  std::string str() { coax_string v = view(); return v.count > 0 ? std::string(v.data, (size_t)v.count) : std::string(); }
};
static coax_string cs(const std::string &s) { return {s.data(), (int64_t)s.size()}; } static coax_string cs(Str s) { return {s.data, s.count}; }
static std::string ss(coax_string s) { return s.count > 0 ? std::string(s.data, (size_t)s.count) : std::string(); }
static coax_string env_cs(const char *k) { const char *v = getenv(k); return v ? coax_string{v, (int64_t)strlen(v)} : coax_string{nullptr, 0}; }
static std::string tv_tmp() { const char *t = getenv("TMPDIR"); std::string d = std::string(t && *t ? t : "/tmp") + "/coax-tv-XXXXXX"; return mkdtemp(&d[0]) ? d : ""; }
static double bits_to_fp(uint32_t w, uint64_t raw) { if (w == 32) { uint32_t u = (uint32_t)raw; float f = 0; memcpy(&f, &u, 4); return f; } double d = 0; memcpy(&d, &raw, 8); return d; }
static uint64_t fp_to_bits(uint32_t w, double d) { if (w == 32) { float f = (float)d; uint32_t u = 0; memcpy(&u, &f, 4); return u; } uint64_t u = 0; memcpy(&u, &d, 8); return u; }
static bool run_cap(const std::vector<std::string> &args, const std::string &in_p, std::string *out) {
  std::string op = in_p + ".cap"; std::vector<char *> av; for (const auto &a : args) av.push_back((char *)a.c_str()); av.push_back(nullptr);
  posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa); posix_spawn_file_actions_addopen(&fa, STDOUT_FILENO, op.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600); posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
  pid_t pid = 0; int err = posix_spawnp(&pid, av[0], &fa, nullptr, av.data(), environ), st = 0; posix_spawn_file_actions_destroy(&fa);
  if (!err) while (waitpid(pid, &st, 0) < 0) if (errno != EINTR) { err = 1; break; }
  bool ok = !err && WIFEXITED(st) && WEXITSTATUS(st) == 0 && read_record(op, out); unlink(op.c_str()); return ok;
}
static void sync_ag(File *f) {
  auto *in = f ? f->check_input.get() : nullptr; if (!in) return;
  for (size_t id = 1; id < in->objects.size() && id < in->ag_nodes.size(); ++id) {
    auto &an = in->ag_nodes[id]; if (an.kind < 16 || an.kind > 39 || !in->objects[id]) continue;
    const auto *e = (const Expr *)in->objects[id]; uint32_t nk = e->kind == ExprKind::hole ? 87u : (uint32_t)e->kind + 16u;
    if (nk != an.kind || an.value != e->int_value || (e->type && an.type != e->type->ck_id)) { if (nk != an.kind) an.a = an.b = an.c = 0; an.kind = nk; an.value = e->int_value; if (e->type) an.type = e->type->ck_id; memcpy(&an.floating, &e->float_value, 8); an.name = {e->text.data, e->text.count}; }
  } }
static bool verify_ctir_lockstep_file(File *file, EmitOptions opts, bool run_c11) {
  opts.wrapping = false; sync_ag(file); auto nodes = file_ag_nodes(file); auto types = file_ag_types(file);
  coax_string sab = env_cs("COAX_SABOTAGE_CTIR"); if (!sab.count) sab = env_cs("COAX_CTIR_SABOTAGE");
  CtirBuf cb; DynSb msg(1024); bool all_ok = true, any_w = false; std::vector<bool> want((size_t)file->checks.count, false);
  for (int32_t i = 0; i < file->checks.count; ++i) if (!file->checks[i]->forall) want[(size_t)i] = any_w = true;
  if (any_w && run_c11 && (g_native.file != file || g_native.results.size() != (size_t)file->checks.count)) native_run(file, want, TEST_STEPS, true);
  for (int32_t i = 0; i < file->checks.count; ++i) {
    CheckDecl *c = file->checks[i]; if (c->forall || !c->proc) continue;
    CheckOutcome ev = run_check(file, c, c->steps ? c->steps : TEST_STEPS, false); if (ev.over_budget) continue;
    bool hc = g_native.file == file && (size_t)i < g_native.results.size() && (g_native.results[(size_t)i].state == NativeResult::passed || g_native.results[(size_t)i].state == NativeResult::trapped);
    if (!CTVD_check_test_lockstep(cb.b(), nodes, types, c->proc->ck_id, cs(c->name), sab, ev.passed, hc, hc && g_native.results[(size_t)i].state == NativeResult::passed, 1000000, msg.sb())) { error_at(file->src, c->loc, "E0720", msg.str()); all_ok = false; } }
  EmitOptions copts = opts; copts.library = true; std::string base_c = run_c11 ? emit_c(file, copts) : ""; DynSb ls_c(base_c.size() + 65536); if (run_c11) CTET_prepare_lockstep_c_prefix(cs(base_c), ls_c.sb());
  size_t cap = (size_t)file->procs.count * 4 + 4; std::vector<coax_t_CTIR_TypeTag> prt(cap); std::unique_ptr<bool[]> ptr(new bool[cap]()); std::vector<uint64_t> pbt(cap); std::vector<int64_t> pnd(cap); int64_t pcnt = 0;
  coax_t_CTVD_ProbeStore store{{prt.data(), (int64_t)cap}, {ptr.get(), (int64_t)cap}, {pbt.data(), (int64_t)cap}, {pnd.data(), (int64_t)cap}, {&pcnt, 1}};
  for (ProcDecl *p : file->procs) {
    coax_t_CTP_ProcSig sig{}; int64_t np = CTVD_prep_probe_proc(cb.b(), nodes, types, p->ck_id, sab, {&sig, 1});
    for (int64_t pi = 0; pi < np; ++pi) {
      uint64_t arg_bits[4] = {}; bool arg_is_f[4] = {}; uint32_t arg_w[4] = {};
      for (int64_t ai = 0; ai < sig.param_count; ++ai) {
        coax_t_CTIR_TypeTag pt = sig.param_tags.e[ai];
        uint32_t wb = CTIR_type_bits(pt);
        uint64_t raw = CTVD_probe_arg_bits(pt, pi, ai);
        arg_is_f[ai] = CTIR_type_is_float(pt);
        arg_w[ai] = wb;
        arg_bits[ai] = arg_is_f[ai] ? raw : CTVD_probe_sbits(pt, raw);
      }
      bool ev_trap = false; uint64_t ev_raw_bits = 0;
      if (eval_scalar_proc_probe(file, p, arg_bits, arg_is_f, arg_w, (size_t)sig.param_count, 200000, &ev_trap, &ev_raw_bits) != 0) continue;
      uint32_t rw = CTIR_type_bits(sig.ret_tag);
      uint64_t eb = (ev_trap || !rw) ? 0 : (CTIR_type_is_float(sig.ret_tag) ? ev_raw_bits : (ev_raw_bits & CTIR_width_mask(rw)));
      if (CTVD_eval_and_record_probe(CTIR_built_module(cb.b()), nodes.data[p->ck_id], p->ck_id, sig, pi, ev_trap, eb, 200000, ls_c.sb(), store, msg.sb()) < 0) { error_at(file->src, p->loc, "E0720", msg.str()); all_ok = false; }
    }
  }
  std::string dir = (run_c11 && pcnt > 0 && all_ok && CTET_finish_lockstep_c(ls_c.sb())) ? tv_tmp() : "", out_txt, cc_b = getenv("COAX_CC") && *getenv("COAX_CC") ? getenv("COAX_CC") : "cc";
  if (!dir.empty()) { std::string cp = dir + "/ls.c", bp = dir + "/ls"; if (write_file(cp, ls_c.str()) && run_cap({cc_b, "-std=c11", "-O1", cp, "-lm", "-o", bp}, cp, &out_txt) && run_cap({bp}, bp, &out_txt)) { int64_t bad = CTVD_verify_c11_stdout(nodes, cs(out_txt), store, msg.sb()); if (bad >= 0) { auto l = nodes.data[pnd[(size_t)bad]].loc; error_at(file->src, {(int32_t)l.line, (int32_t)l.column, (int32_t)l.offset}, "E0720", msg.str()); all_ok = false; } } run_process({"rm", "-rf", dir}); }
  return all_ok; }
static int verify_codegen_cmd(const char *input, EmitOptions opts, const std::string &tv_tgt, const std::string &tv_proc, const std::string &emit_art, const std::string &art_in, const std::string &rec_path, int slice_len, bool fastmath, bool allow_fastmath) {
  opts.library = true; Source src; Arena arena; File file;
  if (!front_end(input, &src, &arena, &file, opts, 1)) { if (g_error_count && !g_json_errors) fprintf(stderr, "%d error%s\n", g_error_count, g_error_count == 1 ? "" : "s"); return 1; }
  uint32_t tgts[5]{}; DynSb bad(256), msg(2048), rows(262144); int64_t nt = CTVD_parse_targets(cs(tv_tgt), {tgts, 5}, bad.sb());
  if (nt <= 0 || ((!emit_art.empty() || !art_in.empty()) && nt != 1)) { fprintf(stderr, nt == 0 ? "coax: verify-codegen requires at least one --target\n" : (nt < 0 ? "coax: unknown verify-codegen target '%s' (expected llvm, arm64, x86_64, ptx, spirv, or all)\n" : "coax: --artifact / --emit-artifact requires a single --target\n"), bad.str().c_str()); return 1; }
  bool ls_ok = verify_ctir_lockstep_file(&file, opts, true), all_ok = ls_ok, first_row = true, apple = false;
#ifdef __APPLE__
  apple = true;
#endif
  auto nodes = file_ag_nodes(&file); auto types = file_ag_types(&file); std::vector<ProcDecl *> procs;
  for (ProcDecl *p : file.procs) if (p->ck_id > 0 && CTVD_proc_eligible(nodes.data[p->ck_id], cs(tv_proc))) procs.push_back(p);
  if (procs.empty()) { error_at(&src, {1, 1, 0}, "E0721", tv_proc.empty() ? "no procedures eligible for translation validation" : "procedure '" + tv_proc + "' not found for translation validation"); return 1; }
  std::string full_c = emit_c(&file, opts), tmp_dir = tv_tmp(), opt_fl = "-O" + std::to_string(CTVD_clamp_opt(opts.optimization)), clang_bin = ss(CTVD_pick_clang(env_cs("COAX_TV_CLANG"), env_cs("COAX_CC"), access("/usr/bin/clang", X_OK) == 0, access("/opt/homebrew/opt/llvm/bin/clang", X_OK) == 0));
  uint64_t max_steps = opts.prove_steps ? opts.prove_steps : 250000ULL; CtirBuf cb;
  for (ProcDecl *p : procs) {
    if (!CTAL_lower_proc_closure(cb.b(), nodes, types, p->ck_id, opts.wrapping, true)) { if (!tv_proc.empty()) { error_at(&src, p->loc, "E0721", "procedure '" + to_std(p->name) + "' exceeds bounded CTIR translation-validation subset"); all_ok = false; } continue; }
    coax_t_CTIR_Module mod = CTIR_built_module(cb.b()); coax_t_CTP_ProcSig sig = CTP_proc_sig(nodes, types, p->ck_id, slice_len);
    DynSb sym_s(512), prep_s(full_c.size() + 1024); CTET_proc_c_symbol(nodes.data[p->ck_id], sym_s.sb()); CTET_prepare_target_c(cs(full_c), sym_s.view(), prep_s.sb());
    std::string c_path = tmp_dir + "/" + sym_s.str() + ".c"; write_file(c_path, prep_s.str());
    for (int64_t ti = 0; ti < nt; ++ti) {
      uint32_t t = tgts[ti]; std::string art; bool got = !art_in.empty() && read_record(art_in, &art);
      if (art_in.empty() && t <= 2) { std::vector<std::string> cmd = {clang_bin, "-std=c11", opt_fl, "-fno-vectorize", "-fno-slp-vectorize", "-fno-stack-protector"}; if (fastmath) cmd.push_back("-ffast-math"); cmd.insert(cmd.end(), {ss(CTVD_clang_flag(t, apple)), "-S", c_path, "-o", "-"}); got = run_cap(cmd, c_path, &art); }
      DynSb em_s(art.size() + 65536); bool ok = CTVD_run_tv_step(nodes, mod, sig, p->ck_id, t, !art_in.empty() || t <= 2, got, cs(art), sym_s.view(), fastmath, allow_fastmath, max_steps, opts.optimization, first_row, em_s.sb(), rows.sb(), msg.sb());
      if (!emit_art.empty() && em_s.pos > 0) write_file(emit_art, em_s.str());
      first_row = false; if (!ok) { all_ok = false; error_at(&src, p->loc, "E0721", msg.str()); } else if (!g_json_errors) fputs(msg.str().c_str(), stdout); } }
  if (!tmp_dir.empty()) run_process({"rm", "-rf", tmp_dir});
  DynSb rec(rows.str().size() + 1024); CTVD_finish_receipt(cs(std::string(input)), all_ok, ls_ok, opts.optimization, rows.view(), rec.sb());
  if (!rec_path.empty()) write_file(rec_path, rec.str());
  if (g_json_errors && !g_diagnostics_json) fwrite(rec.buf.data(), 1, (size_t)rec.pos, stdout);
  if (!all_ok && g_error_count && !g_json_errors) fprintf(stderr, "%d error%s\n", g_error_count, g_error_count == 1 ? "" : "s");
  return all_ok ? 0 : 1; }
}  // namespace ctir_tv
#endif

static int main_impl(int argc, char **argv) {
  g_cli_packages.clear();
  g_no_check_cache = false;
  g_opt_notes = false;
  g_prove_only.clear();
  g_prove_verbose = false;
  g_prove_json = false;
  g_shrink_steps = 256;
  g_no_shrink = false;
  g_worker_schedule.clear();
  g_eval_worker_count = 1;
  g_eval_reverse_workers = false;
  g_emitted_opt_notes.clear();
  if (argc < 2) return usage();
  std::string cmd = argv[1];
  // What `coax status` shows for the build-worker tokens this process holds.
  {
    std::vector<coax_string> cargs;
    for (int i = 1; i < argc; i++) cargs.push_back({argv[i], (int64_t)strlen(argv[i])});
    for (size_t cap = 512;; cap *= 2) {
      std::vector<uint8_t> cb(cap);
      const auto cr = DRJ_format_command({cargs.data(), (int64_t)cargs.size()}, {cb.data(), (int64_t)cap});
      if (!cr.overflow) { g_jobs.command.assign((const char *)cb.data(), (size_t)cr.len); break; }
    }
  }
  if (cmd == "compat") return compat_command(argc, argv);
  if (cmd == "vocab") return vocab_command(argc, argv);
  if (cmd == "check-cache") return check_cache_command(argc, argv);
  if (cmd == "serve") return usage();

  std::vector<coax_string> all_args((size_t)argc);
  for (int i = 0; i < argc; i++) all_args[(size_t)i] = ddg_cstr(argv[i]);
  std::vector<coax_string> units_buf(32), merges_buf(32);
  std::vector<coax_t_DCA_PkgEntry> pkgs_buf(32);
  std::vector<int64_t> workers_buf(64);
  coax_t_DCA_Parsed parsed{};
  for (;;) {
    parsed = DCA_parse({all_args.data(), (int64_t)all_args.size()},
                       {units_buf.data(), (int64_t)units_buf.size()},
                       {merges_buf.data(), (int64_t)merges_buf.size()},
                       {pkgs_buf.data(), (int64_t)pkgs_buf.size()},
                       {workers_buf.data(), (int64_t)workers_buf.size()});
    if (!parsed.overflow) break;
    if (parsed.unit_count > (int64_t)units_buf.size()) units_buf.resize((size_t)parsed.unit_count);
    if (parsed.merge_count > (int64_t)merges_buf.size()) merges_buf.resize((size_t)parsed.merge_count);
    if (parsed.pkg_count > (int64_t)pkgs_buf.size()) pkgs_buf.resize((size_t)parsed.pkg_count);
    if (parsed.worker_count > (int64_t)workers_buf.size()) workers_buf.resize((size_t)parsed.worker_count);
  }
  if (parsed.cmd == 1) { puts(VERSION); return 0; }
  if (parsed.cmd == 2 && parsed.outcome == 0) {
    const std::string root = dca_str(parsed.input);
    std::string digest = compiler_source_digest(root);
    if (digest.empty()) {
      fprintf(stderr, "coax: no compiler sources to hash under '%s/coax'\n", root.c_str());
      return 1;
    }
    puts(digest.c_str());
    return 0;
  }
  if (parsed.cmd == 3 && parsed.outcome == 0) {
    if (parsed.status_jobs) { job_status(stdout, parsed.json); return 0; }
    fputs(parsed.json ? COAX_RELEASE_STATUS_JSON : COAX_RELEASE_STATUS_MARKDOWN, stdout);
    fflush(stdout);
    if (!parsed.json) { fputs("\n", stderr); job_status(stderr, false); }
    return 0;
  }
  if (parsed.cmd == 5 && parsed.outcome == 0) return explain(parsed);

  if (parsed.has_source_map) g_timings.source_map = dca_str(parsed.source_map_path);
  if (parsed.has_profile_report) g_semantic.path = dca_str(parsed.profile_report_path);
  if (parsed.has_timings_path) g_timings.path = dca_str(parsed.timings_path);
  if (parsed.timings_table) g_timings.table = true;
  g_decl_costs.top = (size_t)parsed.timings_top;
  if (parsed.run_steps_given) g_timings.run_steps = parsed.run_steps;
  if (parsed.has_near_percent) g_near_percent = parsed.near_percent;
  if (parsed.has_diagnostics) g_diagnostics_json = parsed.diagnostics_json;
  if (parsed.json || parsed.has_diagnostics) g_json_errors = parsed.json;

  if (parsed.outcome == 2) return usage();
  if (parsed.outcome != 0) {
    if (parsed.err_msg.count > 0) fwrite(parsed.err_msg.data, 1, (size_t)parsed.err_msg.count, stderr);
    return (int)parsed.exit_code;
  }
  const std::string input_str = dca_str(parsed.input), only_str = dca_str(parsed.only);
  const char *input = input_str.c_str();
  const char *only = parsed.has_only ? only_str.c_str() : nullptr;
  std::string out = dca_str(parsed.out), header = dca_str(parsed.header), proto_prefix = dca_str(parsed.proto_prefix);
  std::string kernel = dca_str(parsed.kernel), fill = dca_str(parsed.fill), stroke = dca_str(parsed.stroke);
  std::string vertex = dca_str(parsed.vertex), fragment = dca_str(parsed.fragment);
  std::string functions = dca_str(parsed.functions), vertices = dca_str(parsed.vertices), fragments = dca_str(parsed.fragments);
  std::string computes = dca_str(parsed.computes), bindings = dca_str(parsed.bindings), strip = dca_str(parsed.strip);
  std::string tv_target = dca_str(parsed.tv_target), tv_proc = dca_str(parsed.tv_proc), tv_emit_art = dca_str(parsed.tv_emit_art);
  std::string tv_art_in = dca_str(parsed.tv_art_in), tv_receipt = dca_str(parsed.tv_receipt);
  int tv_slice_len = (int)parsed.tv_slice_len;
  bool tv_fastmath = parsed.tv_fastmath, tv_allow_fastmath = parsed.tv_allow_fastmath, shader_tree = parsed.shader_tree;
  bool keep_c = parsed.keep_c, list = parsed.list, profile_steps = parsed.profile_steps, script_face = parsed.script_face;
  bool declarations = parsed.deps_mode == 1, modules = parsed.deps_mode == 2, lowering = parsed.deps_mode == 3;
  bool effects = parsed.deps_mode == 4, trust = parsed.deps_mode == 5, stack = parsed.deps_mode == 6;
  uint64_t steps = parsed.steps, test_slots = parsed.test_slots;
  uint32_t verification_abi = parsed.verification_abi;

  g_check_slots = parsed.check_slots;
  g_traversal_limit = parsed.traversal;
  g_shrink_steps = parsed.shrink_steps;
  g_no_shrink = parsed.no_shrink;
  g_no_check_cache = parsed.no_check_cache;
  g_target = dca_str(parsed.layout_target);
  g_lower_proc = dca_str(parsed.deps_proc);
  if (parsed.evidence_path.count > 0) g_evidence.path = dca_str(parsed.evidence_path);
  if (parsed.jobs) job_pool().override_jobs = parsed.jobs;
  if (parsed.worker_count > 0) {
    for (int64_t k = 0; k < parsed.worker_count; k++) g_worker_schedule.push_back((int)workers_buf[(size_t)k]);
    g_eval_worker_count = g_worker_schedule.front();
  }
  for (int64_t k = 0; k < parsed.pkg_count; k++) {
    std::string pkg_name, pkg_dir;
    if (parse_package_flag(dca_str(pkgs_buf[(size_t)k].name) + "=" + dca_str(pkgs_buf[(size_t)k].raw_dir), &pkg_name, &pkg_dir))
      g_cli_packages.push_back({pkg_name, pkg_dir});
  }

  EmitOptions opts;
  opts.run_steps = parsed.run_steps;
  opts.run_steps_given = parsed.run_steps_given;
  opts.prove_steps = parsed.prove_steps;
  opts.notes = parsed.notes;
  if (parsed.notes) g_opt_notes = true;
  opts.library = parsed.library;
  opts.goals = parsed.goals;
  opts.freestanding = parsed.freestanding;
  opts.no_float = parsed.no_float;
  opts.bpf = parsed.bpf;
  opts.lock_syscalls = parsed.lock_syscalls;
  opts.emit_sandbox_dir = dca_str(parsed.emit_sandbox_dir);
  opts.sandbox_target = dca_str(parsed.sandbox_target);
  opts.split = (int32_t)parsed.split;
  opts.split_unit = parsed.split_unit;

  MutationOptions mutation;
  mutation.root_only = parsed.root_only;
  for (int64_t k = 0; k < parsed.unit_count; k++) mutation.units.push_back(dca_str(units_buf[(size_t)k]));
  mutation.killers = dca_str(parsed.killers);
  mutation.changed = dca_str(parsed.changed);
  mutation.source_order = parsed.source_order;
  mutation.native = parsed.native;
  mutation.reference = parsed.mutation_reference;
  mutation.stats = parsed.mutation_stats;
  mutation.trace = parsed.mutation_trace;
  mutation.jobs = parsed.jobs;
  mutation.shard = parsed.shard;
  mutation.shards = parsed.shards;
  for (int64_t k = 0; k < parsed.merge_count; k++) mutation.merge.push_back(dca_str(merges_buf[(size_t)k]));

  QueryRequest query{dca_str(parsed.query_form), dca_str(parsed.query_name), false, parsed.query_fresh};

  if (cmd == "deps" || cmd == "layout") {
    const auto t = CK_target({g_target.data(), (int64_t)g_target.size()});
    if (!t.supported) {
      fprintf(stderr, "coax: error[E0612]: layout target '%s' is unsupported: %.*s\n", g_target.c_str(), (int)t.reason.count, t.reason.data);
      return 1;
    }
  }
#ifdef COAX_BOOTSTRAP_IMPORTER
  (void)tv_slice_len; (void)tv_fastmath; (void)tv_allow_fastmath;
  if(cmd=="checks-c"){fprintf(stderr,"coax: native check emission requires the final compiler, not build-only stage0\n");return 1;}
  if(cmd=="verify-codegen"){fprintf(stderr,"coax: verify-codegen requires the final compiler, not build-only stage0\n");return 1;}
  if(!g_timings.source_map.empty()){fprintf(stderr,"coax: source maps require the final compiler, not build-only stage0\n");return 1;}
  if(!g_semantic.path.empty()){fprintf(stderr,"coax: profile reports require the final compiler, not build-only stage0\n");return 1;}
  if(modules){fprintf(stderr,"coax: module revisions require the final compiler, not build-only stage0\n");return 1;}
#endif
  if (DCA_needs_profile_resolve(parsed)) {
    coax_t_CP_Request request{};
    request.legacy_release = parsed.legacy_release;
    request.arithmetic_count = parsed.arithmetic_count;
    request.arithmetic = parsed.arithmetic;
    request.optimization_count = parsed.optimization_count;
    request.optimization = parsed.optimization;
    request.build_profile_count = parsed.build_profile_count;
    request.build_profile = parsed.build_profile;
    request.debug_count = parsed.debug_count;
    request.debug_info = parsed.debug_info;
    request.source_map = parsed.has_source_map;
    const coax_string profile_cmd = DCA_profile_command(ddg_sv(cmd), !vertex.empty() || !fragment.empty());
    auto profile = CP_resolve(profile_cmd, request);
    if (profile.error != COAX_CP_Error_none) {
      auto message = CP_message(profile.error);
      fprintf(stderr, "coax: %.*s\n", (int)message.count, message.data);
      return 1;
    }
    opts.wrapping = profile.arithmetic == 1;
    opts.optimization = (int)profile.optimization;
    opts.development = profile.development;
    opts.debug_info = profile.debug_info;
    opts.profile_identity = (int)profile.identity;
    g_semantic.selection = profile;
    g_semantic.command = cmd;
    g_semantic.resolved = true;
    g_semantic.backend = dca_str(DCA_backend_name(ddg_sv(cmd), profile.native));
  }
  for(const auto &name:{std::string(input),out,header,g_timings.source_map,g_timings.path})if(!profile_destination_disjoint(name))return 1;
  if (cmd == "proto") {
    if (proto_prefix.empty()) return usage();
    proto::Result result = proto::import_file(input, proto_prefix, VERSION);
    if (!result.error.empty()) {
      Source source;source.path=input;
      error_at(&source, {1,1,0}, "E0502", result.error);
      return 1;
    }
    if (out.empty()) fwrite(result.source.data(), 1, result.source.size(), stdout);
    else if (!write_file(out, result.source)) {
      fprintf(stderr, "coax: cannot write '%s'\n", out.c_str());
      return 1;
    }
    return 0;
  }
  opts.quantity_device=cmd=="metal" || cmd=="cuda" || cmd=="metal-compute" || cmd=="spirv" || cmd=="wgsl";
  if (cmd == "metal") {opts.library = true; opts.metal = vertex.empty() && fragment.empty();}
  if (cmd == "cuda") opts.library = opts.cuda = true;
  if (cmd == "metal-compute") opts.library = opts.metal_compute = true;
  if (cmd == "metal" && (!vertex.empty() || !fragment.empty())) {
    Source src; Arena arena; File file; std::string text, report;
    if (!front_end(input, &src, &arena, &file, opts, 1) ||
        !emit_wgsl_module(&file, vertex, fragment, "", "", shader_tree, &text, true, &report)) {
      if (g_error_count && !g_json_errors) fprintf(stderr,"%d error%s\n",g_error_count,g_error_count==1?"":"s");return 1;
    }
    fputs(report.c_str(),stderr);
    if (out.empty()) fwrite(text.data(),1,text.size(),stdout);
    else if (!write_file(out,text)) {fprintf(stderr,"coax: cannot write '%s'\n",out.c_str());return 1;}
    return 0;
  }
  if (cmd == "spirv") {
    // A shader (--vertex/--fragment): the ordinary rules, then the shader
    // subset's lowering. Otherwise the Metal scalar profile, checked as for
    // coax metal, then lowered.
    bool shader = !vertex.empty() || !fragment.empty();
    opts.library = true;
    opts.metal = !shader;
    Source src;
    Arena arena;
    File file;
    std::string words, report;
    bool lowered = front_end(input, &src, &arena, &file, opts, 1) &&
                   (shader ? emit_shader(&file, vertex, fragment, shader_tree, &words, &report) : emit_spirv(&file, kernel, fill, stroke, &words));
    if (lowered && shader) fputs(report.c_str(), stderr);
    if (!lowered) {
      if (g_error_count && !g_json_errors) fprintf(stderr, "%d error%s\n", g_error_count, g_error_count == 1 ? "" : "s");
      return 1;
    }
    if (out.empty()) fwrite(words.data(), 1, words.size(), stdout);
    else if (!write_file(out, words)) {
      fprintf(stderr, "coax: cannot write '%s'\n", out.c_str());
      return 1;
    }
    return 0;
  }
  if (cmd == "wgsl") {
    // WGSL functions from the shader subset (lib/compiler/wgsl.coax): the ordinary rules, then the writer
    opts.library = true;
    Source src;
    Arena arena;
    File file;
    std::string text;
    if (!front_end(input, &src, &arena, &file, opts, 1) || !(functions.empty() ? emit_wgsl_module(&file, vertices, fragments, bindings, strip, shader_tree, &text, false, nullptr, computes)
                                                                      : emit_wgsl(&file, functions, shader_tree, &text))) {
      if (g_error_count && !g_json_errors) fprintf(stderr, "%d error%s\n", g_error_count, g_error_count == 1 ? "" : "s");
      return 1;
    }
    if (out.empty()) fwrite(text.data(), 1, text.size(), stdout);
    else if (!write_file(out, text)) {
      fprintf(stderr, "coax: cannot write '%s'\n", out.c_str());
      return 1;
    }
    return 0;
  }
  if (cmd == "checks-c") {
    opts.library = true;
    Source src;
    Arena arena;
    File file;
    if (!front_end(input, &src, &arena, &file, opts, 1)) return 1;
    // Output paths are effects: never overwrite a consumed source/descriptor.
    if (!out.empty()) {
      auto aliases_output = [&](const std::string &path) {
        std::error_code first_error, second_error, equivalent_error;
        auto output_path = std::filesystem::weakly_canonical(out, first_error);
        auto input_path = std::filesystem::weakly_canonical(path, second_error);
        return (!first_error && !second_error && output_path == input_path) ||
               std::filesystem::equivalent(out, path, equivalent_error);
      };
      for (const auto &unit : src.units) if (aliases_output(unit->canonical)) {
        fprintf(stderr, "coax: check C output aliases source '%s'\n", unit->canonical.c_str());
        return 1;
      }
      for (const auto &path : src.descriptor_inputs) if (aliases_output(path)) {
        fprintf(stderr, "coax: check C output aliases descriptor '%s'\n", path.c_str());
        return 1;
      }
    }
    std::string text;
    {
      TimedPhase phase{"emit"};
      bool emitted = false;
      if (verification_abi == 1) emitted = emit_native_checks_c(&file, opts, only, &text);
      else {
        NativeCheckCPlan plan;
        emitted = plan_native_checks_c(&file, opts, only, verification_abi, &plan) &&
                  prepare_native_check_domains(&file, &plan, TEST_STEPS);
        if (emitted) text = emit_native_checks_c_plan(&file, opts, plan);
      }
      if (!emitted) {
        if (g_error_count && !g_json_errors) fprintf(stderr, "%d error%s\n", g_error_count, g_error_count == 1 ? "" : "s");
        return 1;
      }
    }
    std::string provenance;
    for (const std::string &line : src.import_provenance) provenance += line + "\n";
    text = provenance + text;
    g_timings.generated_bytes = text.size();
    for (const ProcDecl *proc : file.procs) if (proc->origin) ++g_timings.instances;
    g_timings.instance_bytes = g_instance_c_bytes;
    if (!g_semantic.path.empty()) g_semantic.emitted = debug_source_hash(text);
    if (out.empty()) fwrite(text.data(), 1, text.size(), stdout);
    else if (!write_file(out, text)) {
      fprintf(stderr, "coax: cannot write '%s'\n", out.c_str());
      return 1;
    }
    return 0;
  }
  if (cmd == "test" || cmd == "mutate") {
    Source src;
    Arena arena;
    File file;
    if (!profile_destination_disjoint(g_evidence.path)) return 1;
    const uint64_t slots = test_slots ? test_slots : CB_test_slot_limit();
    auto record = [&](int status, bool checked) {
      return write_evidence(cmd, input, &src, opts, checked, status, steps, slots, only, list, mutation);
    };
    if (cmd == "test" && !check_cache_disabled()) compiler_hash_start();
    if (!front_end(input, &src, &arena, &file, opts, opts.library ? 1 : 2, false, cmd == "mutate")) return record(1, false);
    // Checks get their own, larger storage limits (budget.coax): a test may hold a whole world.
    file.ct_memory->slot_limit = slots;
    file.ct_memory->container_limit = CB_test_container_limit();
    file.ct_memory->reset_peaks();
    int st = cmd == "test" ? test_command(&file, steps, only, list, profile_steps) : mutate_command(&arena, &file, mutation);
#ifndef COAX_BOOTSTRAP_IMPORTER
    if (cmd == "test" && !list) {
      const char *ls = getenv("COAX_CTIR_LOCKSTEP");
      if (ls && *ls && strcmp(ls, "0") != 0) {
        if (!ctir_tv::verify_ctir_lockstep_file(&file, opts, true)) st = 1;
      }
    }
#endif
    return record(st, true);
  }
#ifndef COAX_BOOTSTRAP_IMPORTER
  if (cmd == "verify-codegen") {
    return ctir_tv::verify_codegen_cmd(input, opts, tv_target, tv_proc, tv_emit_art, tv_art_in, tv_receipt, tv_slice_len, tv_fastmath, tv_allow_fastmath);
  }
#endif
  if (cmd == "query") {
    query.json = g_json_errors;
    return query_command(input, opts, query);
  }
  std::string text;
  if (cmd == "prove") {
    Source src;
    Arena arena;
    File file;
    g_library_checks = true;
    if (!check_cache_disabled()) compiler_hash_start();
    g_prove_only = only ? std::string(only) : std::string();
    g_prove_verbose = !g_json_errors;
    g_prove_json = g_json_errors && !g_diagnostics_json;
    return front_end(input, &src, &arena, &file, opts, opts.library ? 1 : 2, /*run_checks=*/false) ? 0 : 1;
  }
  if (cmd == "check") {
    if (!compile(input, opts, opts.goals ? Output::goals : Output::none, &text, opts.library ? 1 : 2, nullptr, false, sandbox_stem_for(input, out)))
      return 1;
    if (opts.goals) fwrite(text.data(), 1, text.size(), stdout);
    return 0;
  }
  if (cmd == "script") {
    if (!compile(input, opts, script_face ? Output::script_face : Output::script, &text, 1)) return 1;
    if (out.empty()) fwrite(text.data(), 1, text.size(), stdout);
    else if (!write_file(out, text)) { fprintf(stderr, "coax: cannot write '%s'\n", out.c_str()); return 1; }
    return 0;
  }
  if (cmd == "layout" || cmd == "deps") {
    if (!compile(input, opts, cmd == "deps" ? (declarations ? Output::declarations : modules ? Output::modules : lowering ? Output::lowering : effects ? Output::effects : trust ? Output::trust : stack ? Output::stack : Output::deps) : Output::layout, &text, 2)) return 1;
    fwrite(text.data(), 1, text.size(), stdout);
    return 0;
  }
  if (cmd == "c" || cmd == "header" || cmd == "metal" || cmd == "cuda" || cmd == "metal-compute") {
    if (!compile(input, opts, cmd == "header" ? Output::header : Output::c, &text,
                 cmd != "c" || opts.library ? 1 : 2, header.empty() ? nullptr : &header,
                 false, sandbox_stem_for(input, out)))
      return 1;
    if (out.empty()) {
      fwrite(text.data(), 1, text.size(), stdout);
    } else if (!write_file(out, text)) {
      fprintf(stderr, "coax: cannot write '%s'\n", out.c_str());
      return 1;
    }
    return 0;
  }
  if (cmd == "build") return build(input, out.empty() ? strip_ext(input) : out, opts, keep_c);
  if (cmd == "lib") {
    opts.library = true;
    return build(input, out.empty() ? strip_ext(input) + ".o" : out, opts, keep_c);
  }

  // run: build into a fresh temporary directory, run, clean up.
  const char *tmp = getenv("TMPDIR");
  std::string dir = std::string(tmp && *tmp ? tmp : "/tmp");
  if (dir.back() != '/') dir += '/';
  dir += "coax-run-XXXXXX";
  if (!mkdtemp(&dir[0])) {
    fprintf(stderr, "coax: cannot create a temporary directory\n");
    return 1;
  }
  std::string exe = dir + "/program";
  int rc = build(input, exe, opts, false, sandbox_stem_for(input, ""));
  if (rc == 0) {
    fflush(stdout);
    std::vector<std::string> run_args = {exe};
    if (parsed.has_script_args) {
      for (int k = (int)parsed.script_args_start; k < argc; k++) run_args.push_back(argv[k]);
    }
    rc = run_process(run_args);
  }
  run_process({"rm", "-rf", dir});  // the program, and the .dSYM a -g build leaves on macOS
  return rc;
}

}  // namespace coax

#include <cstdarg>
namespace coax {
#ifdef COAX_BOOTSTRAP_IMPORTER
std::shared_ptr<const UnitLex> serve_find_unit(const std::string &) { return nullptr; }
void serve_keep_unit(const std::shared_ptr<const UnitLex> &) {}
void serve_seed_local_units(const Source *) {}
bool serve_find_const(const std::string &, std::string *) { return false; }
void serve_keep_const(const std::string &, const std::string &) {}
static bool serve_find_cutoff(const std::string &, std::string *) { return false; }
static void serve_keep_cutoff(const std::string &, const std::string &) {}
void serve_watch_file(const std::string &, const std::string &, bool) {}
void serve_record_header(const std::string &) {}
std::vector<std::shared_ptr<const PassedSkeleton>> serve_passed(const std::string &) { return {}; }
void serve_keep_passed(const std::string &, const std::shared_ptr<const PassedSkeleton> &) {}
bool serve_request() { return false; }
void serve_answered() {}
void serve_detach() {}
static const std::string &serve_executable() { static const std::string e; return e; }
static const std::string &serve_compiler() { static const std::string e; return e; }
static void serve_compiler_known(const std::string &) {}
static bool serve_main(int argc, char **argv, int *status) {
  if (argc >= 2 && strcmp(argv[1], "serve") == 0) { fprintf(stderr, "coax serve: off (COAX_SERVE=0, or the build-only stage0)\n"); *status = 1; return true; }
  return false;
}
#else
namespace {
static coax_string drv_sv(const std::string &s) { return {s.data(), (int64_t)s.size()}; }
static std::string drv_str(coax_string s) { return s.data && s.count > 0 ? std::string(s.data, (size_t)s.count) : std::string(); }
struct CompiledResult {
  std::string key, stdout_bytes, stderr_bytes, header_bytes, check_cache_dir;
  std::vector<coax_t_DRV_Watched> wview; std::vector<std::string> wpaths;
  uint64_t unit_count = 0, used = 0, total_bytes = 0; bool had_check_cache = false;
};
struct ServeEntry { std::shared_ptr<const UnitLex> unit; uint64_t used = 0; };
struct ServeState {
  bool request = false, local_memo = false, has_captured_header = false, answered = false, compiler_fresh = false;
  std::unordered_map<uint64_t, std::vector<ServeEntry>> units;
  uint64_t bytes = 0, ct_bytes = 0, cutoff_bytes = 0, compile_bytes = 0, watched_units = 0, hits = 0, misses = 0;
  std::string compiler, captured_header, executable;
  struct Passed { std::vector<std::shared_ptr<const PassedSkeleton>> last; uint64_t used = 0; };
  std::map<std::string, Passed> passed;
  std::vector<std::pair<std::string, std::shared_ptr<const PassedSkeleton>>> passed_fresh;
  std::unordered_map<std::string, std::string> ct_blobs, cutoff_memo;
  std::vector<std::pair<std::string, std::string>> ct_fresh, cutoff_fresh;
  std::unordered_map<std::string, std::shared_ptr<CompiledResult>> compiles;
  std::vector<std::string> watched_paths; std::vector<coax_t_DRV_Watched> watched;
  std::shared_ptr<CompiledResult> compile_fresh; std::vector<std::shared_ptr<const UnitLex>> fresh;
  std::vector<uint64_t> used; int report = -1, client = -1;
};
ServeState &serve_state() { static ServeState *s = new ServeState; return *s; }
std::string drv_read_bytes(const std::string &path) {
  int64_t sz = cxhost_read_path(path.c_str(), nullptr, 0); if (sz <= 0) return {};
  std::string out((size_t)sz, '\0'); int64_t got = cxhost_read_path(path.c_str(), (uint8_t *)out.data(), sz);
  if (got < 0) return {}; out.resize((size_t)got); return out;
}
bool drv_send_frame(int fd, uint32_t kind, const std::string &payload) {
  uint8_t head[16]; const auto hr = DRV_encode_head(kind, payload.size(), {head, 16});
  return hr.ok && cxhost_write_all(fd, head, 16) && cxhost_write_all(fd, (const uint8_t *)payload.data(), (int64_t)payload.size());
}
void report_send(uint32_t kind, const std::string &payload) {
  ServeState &s = serve_state();
  if (s.report >= 0 && !drv_send_frame(s.report, kind, payload)) { close(s.report); s.report = -1; }
}
std::string serve_dir_of_image(const std::string &image) {
  uint8_t out[512];
  const auto r = DRV_serve_dir(drj_env("COAX_SERVE_DIR"), drj_env("HOME"), DRV_hash(drv_sv(image)), image.size(), cxhost_unix_path_cap(), {out, sizeof(out)});
  return r.ok ? std::string((const char *)out, (size_t)r.written) : std::string();
}
std::string drv_stat_id(const std::string &path, bool with_ctime, uint64_t *sz_out = nullptr) {
  uint64_t dev = 0, ino = 0, sz = 0; int64_t mt = 0, ct = 0;
  if (cxhost_stat_file(path.c_str(), &dev, &ino, &sz, &mt, &ct) != 0) return {};
  if (sz_out) *sz_out = sz;
  uint8_t buf[160]; const auto r = DRV_format_stat_id(dev, ino, sz, mt, ct, with_ctime, {buf, sizeof(buf)});
  return r.ok ? std::string((const char *)buf, (size_t)r.written) : std::string();
}
std::string serve_dir_for_exe(const std::string &exe) {
  uint8_t bbuf[512], cpath[512], out[512]; uint64_t sz = 0;
  const auto br = DRV_base_dir(drj_env("COAX_SERVE_DIR"), drj_env("HOME"), {bbuf, sizeof(bbuf)});
  const std::string id = br.ok ? drv_stat_id(exe, true, &sz) : std::string();
  if (id.empty() || sz == 0) return {};
  const std::string base((const char *)bbuf, (size_t)br.written);
  const auto pr = DRV_id_cache_path(drv_sv(base), drv_sv(exe), {cpath, sizeof(cpath)});
  if (!pr.ok) return {};
  const std::string cache_file((const char *)cpath, (size_t)pr.written);
  uint8_t raw_ic[256]; int64_t ic_n = cxhost_read_path(cache_file.c_str(), raw_ic, sizeof(raw_ic) - 1);
  if (ic_n > 0) {
    const auto lk = DRV_lookup_id_cache({(const char *)raw_ic, ic_n}, drv_sv(id), drv_sv(base), cxhost_unix_path_cap(), {out, sizeof(out)});
    if (lk.ok) return std::string((const char *)out, (size_t)lk.written);
  }
  const std::string img = drv_read_bytes(exe); if (img.empty()) return {};
  const uint64_t h = DRV_hash(drv_sv(img)); uint8_t lbuf[64], rec[384];
  const auto lr = DRV_format_leaf(h, img.size(), {lbuf, sizeof(lbuf)});
  if (lr.ok && cxhost_dir_usable(base.c_str())) {
    const auto er = DRV_encode_id_cache(drv_sv(id), {(const char *)lbuf, lr.written}, {rec, sizeof(rec)});
    if (er.ok) cxhost_write_rename_atomic_path(cache_file.c_str(), (cache_file + "." + std::to_string((long long)getpid())).c_str(), rec, er.written);
  }
  const auto sr = DRV_serve_dir(drj_env("COAX_SERVE_DIR"), drj_env("HOME"), h, img.size(), cxhost_unix_path_cap(), {out, sizeof(out)});
  return sr.ok ? std::string((const char *)out, (size_t)sr.written) : std::string();
}
uint64_t unit_bytes_of(const UnitLex &u) { return DRV_unit_bytes(u.text.size(), u.tokens.size(), sizeof(UnitToken), u.decoded.size()); }
std::string encode_unit_lex(const UnitLex &u) {
  const coax_string tb{(const char *)u.tokens.data(), (int64_t)(u.tokens.size() * sizeof(UnitToken))};
  for (size_t cap = (size_t)unit_bytes_of(u) + 128;; cap *= 2) {
    std::vector<uint8_t> buf(cap);
    const auto r = DRV_encode_unit_record(u.syntax, drv_sv(u.text), u.tokens.size(), tb, drv_sv(u.decoded), drv_sv(u.text_sha), drv_sv(u.token_sum), {buf.data(), (int64_t)cap});
    if (!r.overflow) return r.ok ? std::string((const char *)buf.data(), (size_t)r.written) : std::string();
  }
}
std::string encode_kv_pair(const std::string &k, const std::string &v) {
  std::vector<uint8_t> buf(k.size() + v.size() + 32);
  const auto r = DRV_encode_kv(drv_sv(k), drv_sv(v), {buf.data(), (int64_t)buf.size()});
  return r.ok ? std::string((const char *)buf.data(), (size_t)r.written) : std::string();
}
std::string encode_compiled(const CompiledResult &c) {
  for (size_t cap = (size_t)c.total_bytes + 512;; cap *= 2) {
    std::vector<uint8_t> buf(cap);
    const auto r = DRV_encode_compile_record(drv_sv(c.key), drv_sv(c.stdout_bytes), drv_sv(c.stderr_bytes), drv_sv(c.header_bytes), c.unit_count,
                                             c.had_check_cache, drv_sv(c.check_cache_dir), {c.wview.data(), (int64_t)c.wview.size()}, {buf.data(), (int64_t)cap});
    if (!r.overflow) return r.ok ? std::string((const char *)buf.data(), (size_t)r.written) : std::string();
  }
}
void request_finish(int status) {
  ServeState &s = serve_state(); fflush(stdout); fflush(stderr); report_send(2, "");
  if (s.client >= 0) { uint8_t rep[5]; DRV_encode_done_exit(status, {rep, 5}); cxhost_write_all(s.client, rep, 5); close(s.client); s.client = -1; }
  int dn = open("/dev/null", O_RDWR); if (dn >= 0) { dup2(dn, 0); dup2(dn, 1); dup2(dn, 2); if (dn > 2) close(dn); }
  if (s.report >= 0) cxhost_set_sock_timeout(s.report, 1, 10);
  if (s.compiler_fresh) report_send(4, s.compiler);
  for (const auto &u : s.fresh) report_send(3, encode_unit_lex(*u));
  for (const auto &[ent, ps] : s.passed_fresh) report_send(7, passed_record(ent, *ps));
  for (const auto &[k, b] : s.ct_fresh) report_send(9, encode_kv_pair(k, b));
  for (const auto &[k, v] : s.cutoff_fresh) report_send(11, encode_kv_pair(k, v));
  if (s.compile_fresh) report_send(10, encode_compiled(*s.compile_fresh));
  if (s.answered) report_send(8, "");
  std::vector<uint8_t> ubuf(16 + s.used.size() * 8);
  const auto ur = DRV_encode_used(s.hits, s.misses, {s.used.data(), (int64_t)s.used.size()}, {ubuf.data(), (int64_t)ubuf.size()});
  if (ur.ok) report_send(5, std::string((const char *)ubuf.data(), (size_t)ur.written));
  report_send(6, "");
}
struct RunRequest { std::string executable, directory; std::vector<std::string> args, env; uint32_t mask = 022; int32_t priority = 0; };
bool parse_run_req(const std::string &payload, RunRequest *out) {
  for (size_t acap = 32, ecap = 128;; acap *= 2, ecap *= 2) {
    std::vector<coax_string> av(acap), ev(ecap);
    const auto r = DRV_decode_run_req(drv_sv(payload), {av.data(), (int64_t)acap}, {ev.data(), (int64_t)ecap});
    if (r.overflow) continue;
    if (!r.ok) return false;
    out->executable = drv_str(r.exe); out->directory = drv_str(r.cwd); out->mask = r.mask; out->priority = r.priority;
    out->args.clear(); out->env.clear();
    for (int64_t i = 0; i < r.argc; i++) out->args.push_back(drv_str(av[(size_t)i]));
    for (int64_t j = 0; j < r.envc; j++) out->env.push_back(drv_str(ev[(size_t)j]));
    return true;
  }
}
static bool drv_write_fd_sigpipe(int fd, const std::string &data) {
  for (size_t at = 0; at < data.size();) {
    ssize_t n = write(fd, data.data() + at, data.size() - at);
    if (n < 0) { if (errno == EINTR) continue; if (errno == EPIPE) raise(SIGPIPE); return false; }
    at += (size_t)n;
  }
  return true;
}
[[noreturn]] void request_run(const RunRequest &run, int streams[3], int client, int report, pid_t resident) {
  ServeState &s = serve_state(); s.request = true; s.report = report; s.client = client; s.executable = run.executable;
  setpgid(0, 0); cxhost_die_with_parent((int32_t)resident);
  for (int sig : {SIGPIPE, SIGCHLD, SIGTERM, SIGINT, SIGHUP}) signal(sig, SIG_DFL);
  bool ok = chdir(run.directory.c_str()) == 0;
  for (int i = 0; ok && i < 3; i++) ok = dup2(streams[i], i) == i;
  for (int i = 0; i < 3; i++) if (streams[i] > 2) close(streams[i]);
  if (!ok) _exit(125);
  umask((mode_t)run.mask); errno = 0; int prio = getpriority(PRIO_PROCESS, 0);
  if (errno == 0 && run.priority > prio) setpriority(PRIO_PROCESS, 0, run.priority);
  g_timings.start = std::chrono::steady_clock::now();
  std::vector<std::string> names;
  for (char **e = environ; e && *e; e++) { const char *eq = strchr(*e, '='); names.push_back(eq ? std::string(*e, (size_t)(eq - *e)) : std::string(*e)); }
  for (const auto &nm : names) unsetenv(nm.c_str());
  for (const auto &ent : run.env) { size_t eq = ent.find('='); if (eq != std::string::npos && eq > 0) setenv(ent.substr(0, eq).c_str(), ent.c_str() + eq + 1, 1); }
  std::vector<char *> argv; for (const auto &a : run.args) argv.push_back((char *)a.c_str()); argv.push_back(nullptr);
  uint8_t started = 'A', go = 0;
  if (!cxhost_write_all(client, &started, 1) || !cxhost_read_all(client, &go, 1) || go != 'G') _exit(125);
  report_send(1, "");
  if (const char *hold = getenv("COAX_SERVE_TEST_HOLD_MS")) {
    uint64_t ms = std::min<uint64_t>(60000, DRV_env_u64({hold, (int64_t)strlen(hold)}, 0));
    timespec wt{(time_t)(ms / 1000), (long)(ms % 1000) * 1000000L}; while (nanosleep(&wt, &wt) != 0 && errno == EINTR) {}
  }
  std::vector<coax_string> av(run.args.size()), ev(run.env.size());
  for (size_t i = 0; i < run.args.size(); i++) av[i] = drv_sv(run.args[i]);
  for (size_t i = 0; i < run.env.size(); i++) ev[i] = drv_sv(run.env[i]);
  std::string canon_entry, ckey, header_path;
  if (run.args.size() >= 3 && !run.args[2].empty() && run.args[2][0] != '-') {
    std::error_code ec; auto cp = std::filesystem::weakly_canonical(run.args[2], ec); canon_entry = ec ? run.args[2] : cp.string();
  }
  for (size_t kcap = 1024;; kcap *= 2) {
    std::vector<uint8_t> kb(kcap); std::vector<coax_string> esc(std::max<size_t>(1, ev.size()));
    const auto kr = DRV_compile_cache_key(drv_sv(run.directory), run.mask, {av.data(), (int64_t)av.size()}, drv_sv(canon_entry),
                                          {ev.data(), (int64_t)ev.size()}, {esc.data(), (int64_t)esc.size()}, {kb.data(), (int64_t)kcap});
    if (kr.overflow) continue;
    if (kr.ok) { ckey.assign((const char *)kb.data(), (size_t)kr.key_len); header_path = drv_str(kr.header_path); }
    break;
  }
  if (!ckey.empty()) {
    auto it = s.compiles.find(ckey);
    if (it != s.compiles.end()) {
      const CompiledResult &ce = *it->second;
      bool valid = !ce.wview.empty() && (!ce.had_check_cache || cxhost_dir_nonempty(ce.check_cache_dir.c_str()));
      std::string scratch;
      for (size_t i = 0; valid && i < ce.wview.size(); i++) {
        uint64_t st_sz = 0; bool st_ok = cxhost_stat_file(ce.wpaths[i].c_str(), nullptr, nullptr, &st_sz, nullptr, nullptr) == 0;
        if (!st_ok || st_sz != ce.wview[i].size) { valid = false; break; }
        scratch.resize((size_t)st_sz);
        if (st_sz > 0 && cxhost_read_path(ce.wpaths[i].c_str(), (uint8_t *)scratch.data(), (int64_t)st_sz) != (int64_t)st_sz) { valid = false; break; }
        valid = DRV_watched_valid(st_ok, true, st_sz, ce.wview[i].size, ce.wview[i].hash, drv_sv(scratch));
      }
      if (valid && !header_path.empty() && !write_file(header_path, ce.header_bytes)) valid = false;
      if (valid) { drv_write_fd_sigpipe(1, ce.stdout_bytes); drv_write_fd_sigpipe(2, ce.stderr_bytes); s.hits += ce.unit_count; request_finish(0); exit(0); }
    }
  }
  auto mk_tmp = []() -> int { char tpl[] = "/tmp/coax-sc-XXXXXX"; int fd = mkstemp(tpl); if (fd >= 0) { unlink(tpl); fcntl(fd, F_SETFD, FD_CLOEXEC); } return fd; };
  int orig_out = -1, orig_err = -1, cap_out = -1, cap_err = -1;
  if (!ckey.empty()) {
    cap_out = mk_tmp(); cap_err = mk_tmp();
    if (cap_out >= 0 && cap_err >= 0 && (orig_out = dup(1)) >= 0 && (orig_err = dup(2)) >= 0) {
      fcntl(orig_out, F_SETFD, FD_CLOEXEC); fcntl(orig_err, F_SETFD, FD_CLOEXEC); dup2(cap_out, 1); dup2(cap_err, 2);
    } else for (int *fp : {&orig_out, &orig_err, &cap_out, &cap_err}) if (*fp >= 0) { close(*fp); *fp = -1; }
  }
  int status = finish_profile(main_impl((int)run.args.size(), argv.data()));
  if (orig_out >= 0) {
    fflush(stdout); fflush(stderr); dup2(orig_out, 1); dup2(orig_err, 2); close(orig_out); close(orig_err);
    auto read_cap = [](int fd, std::string *out, bool *big) {
      struct stat st; if (fstat(fd, &st) != 0 || st.st_size < 0) return;
      if ((uint64_t)st.st_size > (24u << 20)) { *big = true; return; }
      out->resize((size_t)st.st_size); lseek(fd, 0, SEEK_SET);
      if (st.st_size > 0 && !cxhost_read_all(fd, (uint8_t *)out->data(), st.st_size)) *big = true;
    };
    auto fwd = [](int sfd, int dfd) {
      lseek(sfd, 0, SEEK_SET); char buf[65536];
      for (;;) { ssize_t n = read(sfd, buf, sizeof(buf)); if (n < 0) { if (errno == EINTR) continue; break; } if (n == 0) break; drv_write_fd_sigpipe(dfd, std::string(buf, (size_t)n)); }
    };
    bool big = false; std::string out_s, err_s;
    if (status == 0 && !s.watched.empty() && header_path.empty() != s.has_captured_header) {
      read_cap(cap_out, &out_s, &big); read_cap(cap_err, &err_s, &big);
      if (!big && out_s.size() + err_s.size() + s.captured_header.size() <= (24u << 20)) {
        drv_write_fd_sigpipe(1, out_s); drv_write_fd_sigpipe(2, err_s);
        auto res = std::make_shared<CompiledResult>();
        res->key = ckey; res->stdout_bytes = std::move(out_s); res->stderr_bytes = std::move(err_s);
        res->header_bytes = std::move(s.captured_header); res->unit_count = s.watched_units;
        res->wpaths = std::move(s.watched_paths); res->wview.resize(res->wpaths.size());
        for (size_t i = 0; i < res->wpaths.size(); i++) res->wview[i] = {drv_sv(res->wpaths[i]), s.watched[i].size, s.watched[i].hash};
        const char *cce = getenv("COAX_CHECK_CACHE"); uint8_t ccb[512];
        const auto ccr = DRV_check_cache_dir(cce != nullptr, drj_env("COAX_CHECK_CACHE"), drj_env("HOME"), {ccb, sizeof(ccb)});
        if (ccr.ok && ccr.written > 0) res->check_cache_dir.assign((const char *)ccb, (size_t)ccr.written);
        res->had_check_cache = !res->check_cache_dir.empty() && cxhost_dir_nonempty(res->check_cache_dir.c_str());
        res->total_bytes = DRV_compile_bytes(res->key.size(), res->stdout_bytes.size(), res->stderr_bytes.size(), res->header_bytes.size(), res->check_cache_dir.size(), {res->wview.data(), (int64_t)res->wview.size()});
        s.compile_fresh = std::move(res);
      } else { fwd(cap_out, 1); fwd(cap_err, 2); }
    } else { fwd(cap_out, 1); fwd(cap_err, 2); }
    close(cap_out); close(cap_err);
  }
  if (status != 0) report_stale_compiler();
  request_finish(status); exit(status);
}
struct Resident {
  std::string dir, image; int log = -1, listener = -1, lock = -1, wake_fd = -1;
  uint64_t requests = 0, hits = 0, misses = 0, evicted = 0, limit = 0, idle = 0, answered = 0;
  uint64_t cap = 1, timeout = 0, queued_total = 0, timed_out = 0, lingered = 0, log_lines = 0;
  bool draining = false, stop = false;
  std::chrono::steady_clock::time_point began = std::chrono::steady_clock::now(), active = began, binary_checked = began;
  struct Live { pid_t pid = -1; int client = -1, report = -1; std::string in, what; bool running = false, replied = false, ended = false, killed = false; std::chrono::steady_clock::time_point began, replied_at; };
  struct Waiting { int client = -1; int streams[3] = {-1, -1, -1}; RunRequest run; std::string what; };
  std::vector<Live> live; std::vector<Waiting> waiting; std::map<std::string, std::string> verified;
};
void resident_log_open(Resident &r, bool keep_last) {
  const std::string path = r.dir + "/log"; uint64_t sz = 0;
  if (keep_last && cxhost_stat_file(path.c_str(), nullptr, nullptr, &sz, nullptr, nullptr) == 0 && sz > 0) rename(path.c_str(), (path + ".1").c_str());
  if (r.log >= 0) close(r.log);
  r.log = open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
}
void resident_log(Resident &r, const char *fmt, ...) {
  if (r.log < 0) return;
  struct stat st; if (++r.log_lines % 256 == 0 && fstat(r.log, &st) == 0 && st.st_size > (4 << 20)) resident_log_open(r, true);
  char msg[960]; va_list ap; va_start(ap, fmt); vsnprintf(msg, sizeof(msg), fmt, ap); va_end(ap); cxhost_log_line(r.log, msg);
}
bool same_binary(Resident &r, const std::string &path) {
  const std::string id = drv_stat_id(path, false); if (id.empty()) return false;
  auto kn = r.verified.find(path); if (kn != r.verified.end() && kn->second == id) return true;
  if (drv_read_bytes(path) != r.image || drv_stat_id(path, false) != id) return false;
  r.verified[path] = id; return true;
}
void resident_evict(Resident &r) {
  ServeState &s = serve_state(); if (s.bytes <= r.limit) return;
  struct Slot { uint64_t hash; const UnitLex *ptr; };
  std::vector<Slot> refs; std::vector<uint64_t> used, sizes;
  for (const auto &[h, b] : s.units) for (const auto &e : b) { refs.push_back({h, e.unit.get()}); used.push_back(e.used); sizes.push_back(unit_bytes_of(*e.unit)); }
  if (refs.empty()) return;
  std::unique_ptr<bool[]> ev(new bool[refs.size()]);
  const auto plan = DRV_plan_unit_evict({used.data(), (int64_t)used.size()}, {sizes.data(), (int64_t)sizes.size()}, s.bytes, r.limit, {ev.get(), (int64_t)refs.size()});
  for (size_t k = 0; k < refs.size(); k++) if (ev[k]) {
    auto &b = s.units[refs[k].hash];
    for (size_t i = 0; i < b.size(); i++) if (b[i].unit.get() == refs[k].ptr) { b.erase(b.begin() + (std::ptrdiff_t)i); break; }
    if (b.empty()) s.units.erase(refs[k].hash);
  }
  s.bytes = s.bytes >= plan.freed_bytes ? s.bytes - plan.freed_bytes : 0; r.evicted += (uint64_t)plan.count;
}
void resident_keep_unit(Resident &r, const std::string &payload) {
  ServeState &s = serve_state(); const auto du = DRV_decode_unit_record(drv_sv(payload), sizeof(UnitToken), 16777216);
  if (!du.ok) return;
  auto unit = std::make_shared<UnitLex>(); unit->syntax = du.syntax; unit->text = drv_str(du.text);
  unit->tokens.resize((size_t)du.token_count); memcpy(unit->tokens.data(), du.token_bytes.data, (size_t)du.token_count * sizeof(UnitToken));
  unit->decoded = drv_str(du.decoded); unit->text_sha = drv_str(du.text_sha); unit->token_sum = drv_str(du.token_sum);
  std::vector<coax_t_DRV_TokenSpan> sp(unit->tokens.size());
  for (size_t i = 0; i < unit->tokens.size(); i++) sp[i] = {unit->tokens[i].text, unit->tokens[i].count, unit->tokens[i].decoded, unit->tokens[i].decoded_count};
  if (!DRV_validate_unit_tokens({sp.data(), (int64_t)sp.size()}, unit->text.size(), unit->decoded.size())) return;
  auto &bucket = s.units[DRV_hash(drv_sv(unit->text))];
  for (auto &e : bucket) if (e.unit->text == unit->text) {
    if (unit->syntax) e.unit->syntax = true;
    if (e.unit->text_sha.empty()) e.unit->text_sha = unit->text_sha;
    if (e.unit->token_sum.empty()) e.unit->token_sum = unit->token_sum;
    e.used = r.requests; return;
  }
  s.bytes += unit_bytes_of(*unit); bucket.push_back({unit, r.requests}); resident_evict(r);
}
void resident_report(Resident &r, Resident::Live &live, uint32_t kind, const std::string &payload) {
  ServeState &s = serve_state();
  if (kind == 1) { live.running = true; return; }
  if (kind == 2) { live.replied = true; if (live.client >= 0) { close(live.client); live.client = -1; } return; }
  if (kind == 3) { resident_keep_unit(r, payload); return; }
  if (kind == 4) { if (payload.size() == 64 && s.compiler.empty()) s.compiler = payload; return; }
  if (kind == 8) { r.answered++; return; }
  if (kind == 6) { live.ended = true; return; }
  if (kind == 7) {
    std::string entry; const auto ps = passed_parse(payload, &entry); if (!ps || entry.empty()) return;
    auto &kept = s.passed[entry]; kept.used = r.requests; bool sf[4] = {};
    for (size_t i = 0; i < kept.last.size() && i < 4; i++) sf[i] = passed_same_options(*kept.last[i], *ps);
    const auto upd = DRV_passed_slot_replace({sf, (int64_t)kept.last.size()});
    if (upd.replace_idx >= 0) kept.last.erase(kept.last.begin() + (std::ptrdiff_t)upd.replace_idx);
    kept.last.insert(kept.last.begin(), ps);
    if ((int64_t)kept.last.size() > upd.trim_to) kept.last.resize((size_t)upd.trim_to);
    for (;;) {
      std::vector<std::string> keys; std::vector<uint64_t> used;
      for (const auto &[k, v] : s.passed) { keys.push_back(k); used.push_back(v.used); }
      int64_t idx = DRV_passed_evict_entry({used.data(), (int64_t)used.size()}); if (idx < 0) break;
      s.passed.erase(keys[(size_t)idx]);
    }
    return;
  }
  if (kind == 5) {
    for (size_t cap = std::max<size_t>(16, payload.size() / 8 + 1);; cap *= 2) {
      std::vector<uint64_t> hs(cap); const auto ur = DRV_decode_used(drv_sv(payload), {hs.data(), (int64_t)cap});
      if (ur.overflow) continue;
      if (ur.ok) {
        r.hits += ur.hits; r.misses += ur.misses;
        for (int64_t i = 0; i < ur.hash_count; i++) { auto it = s.units.find(hs[(size_t)i]); if (it != s.units.end()) for (auto &e : it->second) e.used = r.requests; }
        resident_log(r, "pid %lld: %llu unit lexes reused, %llu made; memo %llu MiB", (long long)live.pid, (unsigned long long)ur.hits, (unsigned long long)ur.misses, (unsigned long long)(s.bytes >> 20));
      }
      break;
    }
    return;
  }
  if (kind == 9 || kind == 11) {
    const auto kv = DRV_decode_kv(drv_sv(payload)); if (!kv.ok) return;
    std::string k = drv_str(kv.k), v = drv_str(kv.v);
    if (kind == 9) {
      const auto ad = DRV_const_admit(k.size(), v.size(), s.ct_blobs.count(k) != 0, s.ct_blobs.size(), s.ct_bytes);
      if (ad.accept) { if (ad.clear_first) s.ct_blobs.clear(); s.ct_bytes = ad.next_bytes; s.ct_blobs.emplace(std::move(k), std::move(v)); }
    } else {
      const auto ad = DRV_cutoff_admit(k.size(), v.size(), s.cutoff_memo.count(k) != 0, s.cutoff_memo.size(), s.cutoff_bytes);
      if (ad.accept) { if (ad.clear_first) s.cutoff_memo.clear(); s.cutoff_bytes = ad.next_bytes; s.cutoff_memo.emplace(std::move(k), std::move(v)); }
    }
    return;
  }
  if (kind == 10) {
    for (size_t wcap = 32;; wcap *= 2) {
      std::vector<coax_t_DRV_Watched> wv(wcap);
      const auto dc = DRV_decode_compile_record(drv_sv(payload), {wv.data(), (int64_t)wcap}, 16384, 32ull << 20);
      if (dc.overflow) continue;
      if (!dc.ok) break;
      auto rec = std::make_shared<CompiledResult>();
      rec->key = drv_str(dc.key); rec->stdout_bytes = drv_str(dc.stdout_bytes); rec->stderr_bytes = drv_str(dc.stderr_bytes);
      rec->header_bytes = drv_str(dc.header_bytes); rec->unit_count = dc.unit_count; rec->had_check_cache = dc.had_check_cache;
      rec->check_cache_dir = drv_str(dc.check_cache_dir); rec->used = r.requests; rec->total_bytes = dc.total_bytes;
      rec->wpaths.resize((size_t)dc.watched_count); rec->wview.resize((size_t)dc.watched_count);
      for (int64_t i = 0; i < dc.watched_count; i++) { rec->wpaths[(size_t)i] = drv_str(wv[(size_t)i].path); rec->wview[(size_t)i] = {drv_sv(rec->wpaths[(size_t)i]), wv[(size_t)i].size, wv[(size_t)i].hash}; }
      auto ex = s.compiles.find(rec->key); if (ex != s.compiles.end()) { s.compile_bytes -= ex->second->total_bytes; s.compiles.erase(ex); }
      if (!s.compiles.empty()) {
        std::vector<std::string> keys; std::vector<uint64_t> used, sizes;
        for (const auto &[ck, cv] : s.compiles) { keys.push_back(ck); used.push_back(cv->used); sizes.push_back(cv->total_bytes); }
        std::unique_ptr<bool[]> ev(new bool[keys.size()]);
        const auto ep = DRV_plan_compile_evict({used.data(), (int64_t)used.size()}, {sizes.data(), (int64_t)sizes.size()}, s.compile_bytes, rec->total_bytes, {ev.get(), (int64_t)keys.size()});
        for (size_t i = 0; i < keys.size(); i++) if (ev[i]) s.compiles.erase(keys[i]);
        s.compile_bytes = s.compile_bytes >= ep.freed_bytes ? s.compile_bytes - ep.freed_bytes : 0;
      }
      s.compile_bytes += rec->total_bytes; const std::string rk = rec->key; s.compiles.emplace(rk, std::move(rec)); break;
    }
  }
}
bool resident_read(Resident &r, Resident::Live &live) {
  uint8_t buf[65536];
  for (;;) {
    int64_t n = cxhost_recv_nonblock(live.report, buf, sizeof(buf));
    if (n <= 0) { if (n < 0) live.ended = true; break; }
    live.in.append((const char *)buf, (size_t)n); if ((size_t)n < sizeof(buf)) break;
  }
  int64_t at = 0;
  for (;;) {
    const auto st = DRV_next_report_frame(drv_sv(live.in), at);
    if (st.state != 1) { if (st.state == 2) live.ended = true; break; }
    resident_report(r, live, st.kind, live.in.substr((size_t)st.payload_off, (size_t)st.payload_len)); at = st.next_at;
  }
  if (at > 0) live.in.erase(0, (size_t)at);
  if (live.ended && live.report >= 0) { close(live.report); live.report = -1; }
  return !live.ended;
}
void close_streams3(int s[3]) { for (int i = 0; i < 3; i++) if (s[i] >= 0) close(s[i]); }
std::string resident_status_text(const Resident &r) {
  const ServeState &s = serve_state(); uint64_t units = 0, passed = 0;
  for (const auto &[h, b] : s.units) units += b.size();
  for (const auto &[e, k] : s.passed) passed += k.last.size();
  const int64_t up = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - r.began).count();
  uint8_t buf[1536];
  const auto sr = DRV_render_status((int64_t)getpid(), up, r.requests, r.live.size(), r.waiting.size(), r.cap, r.timeout, r.timed_out, r.queued_total,
                                    r.lingered, r.draining, units, s.bytes, r.limit, r.evicted, r.hits, r.misses, passed, r.answered, r.idle, drv_sv(r.dir), {buf, sizeof(buf)});
  return sr.ok ? std::string((const char *)buf, (size_t)sr.written) : std::string();
}
void resident_start(Resident &r, int fd, int streams[3], const RunRequest &run, const std::string &what) {
  auto refuse = [&](const char *why) { uint8_t rep = 'R'; cxhost_write_all(fd, &rep, 1); close(fd); close_streams3(streams); resident_log(r, "refused: %s", why); };
  int32_t rep_pair[2] = {-1, -1}; if (cxhost_report_pair(rep_pair) != 0) return refuse("no socket pair");
  r.requests++; const pid_t res_pid = getpid(), pid = fork();
  if (pid < 0) { close(rep_pair[0]); close(rep_pair[1]); return refuse("fork failed"); }
  if (pid == 0) {
    close(rep_pair[0]);
    for (int f : {r.listener, r.lock, r.log}) if (f >= 0) close(f);
    cxhost_resident_signals_close_child();
    for (const auto &o : r.live) { if (o.client >= 0) close(o.client); if (o.report >= 0) close(o.report); }
    for (const auto &o : r.waiting) { close(o.client); for (int f : o.streams) if (f >= 0) close(f); }
    fcntl(rep_pair[1], F_SETFD, FD_CLOEXEC); cxhost_set_sock_timeout(fd, 0, 0);
    request_run(run, streams, fd, rep_pair[1], res_pid);
  }
  close(rep_pair[1]); close_streams3(streams); fcntl(rep_pair[0], F_SETFD, FD_CLOEXEC);
  Resident::Live lv; lv.pid = pid; lv.client = fd; lv.report = rep_pair[0]; lv.began = std::chrono::steady_clock::now(); lv.what = what;
  resident_log(r, "pid %lld: %s (in %s)", (long long)pid, lv.what.c_str(), run.directory.c_str());
  r.live.push_back(std::move(lv));
}
void resident_accept(Resident &r) {
  int fd = cxhost_unix_accept(r.listener, 2); if (fd < 0) return;
  uint8_t hraw[16]; int32_t streams[3]; bool rcv_ok = cxhost_recv_head(fd, hraw, streams) != 0;
  const auto hc = rcv_ok ? DRV_check_client_head({(const char *)hraw, 16}) : coax_t_DRV_HeadCheck{};
  std::string payload; bool head_ok = hc.ok;
  if (head_ok && hc.length > 0) { payload.resize((size_t)hc.length); head_ok = cxhost_read_all(fd, (uint8_t *)payload.data(), (int64_t)hc.length) != 0; }
  RunRequest run; bool run_ok = head_ok && hc.kind == 1 ? parse_run_req(payload, &run) : false;
  const auto dec = DRV_accept_decide(head_ok, hc.kind, run_ok, streams[0] >= 0, run_ok ? same_binary(r, run.executable) : false, r.draining, r.live.size(), r.waiting.size(), r.cap);
  if (dec.action == 0) { uint8_t rep = 'R'; cxhost_write_all(fd, &rep, 1); close(fd); close_streams3(streams); resident_log(r, "refused: %s", drv_str(dec.why).c_str()); return; }
  if (dec.action == 1 || dec.action == 2) {
    const std::string txt = resident_status_text(r); cxhost_write_all(fd, (const uint8_t *)txt.data(), (int64_t)txt.size());
    close(fd); close_streams3(streams); if (dec.action == 2) r.stop = true; return;
  }
  std::vector<coax_string> av(run.args.size()); for (size_t i = 0; i < run.args.size(); i++) av[i] = drv_sv(run.args[i]);
  uint8_t wbuf[512]; const auto wr = DRV_format_what({av.data(), (int64_t)av.size()}, {wbuf, sizeof(wbuf)});
  std::string what = wr.ok ? std::string((const char *)wbuf, (size_t)wr.written) : std::string();
  if (dec.action == 3) {
    uint8_t q = 'Q'; if (!cxhost_write_all(fd, &q, 1)) { close(fd); close_streams3(streams); return; }
    Resident::Waiting w; w.client = fd; for (int i = 0; i < 3; i++) w.streams[i] = streams[i]; w.run = std::move(run); w.what = what;
    r.waiting.push_back(std::move(w)); r.queued_total++;
    resident_log(r, "waiting (%zu running, %zu waiting): %s", r.live.size(), r.waiting.size(), what.c_str()); return;
  }
  int st_fds[3] = {streams[0], streams[1], streams[2]}; resident_start(r, fd, st_fds, run, what);
}
void resident_reap(Resident &r) {
  for (;;) {
    int32_t exited = 0, code = 0, sigd = 0, signum = 0, pid = cxhost_reap_any(&exited, &code, &sigd, &signum);
    if (pid <= 0) break;
    for (size_t i = 0; i < r.live.size(); i++) if (r.live[i].pid == (pid_t)pid) {
      auto &lv = r.live[i];
      for (int rd = 0; lv.report >= 0 && rd < 64 && resident_read(r, lv); rd++) {}
      if (lv.report >= 0) { close(lv.report); lv.report = -1; }
      if (lv.client >= 0) { uint8_t rep[5]; int64_t rn = DRV_encode_reap_reply(lv.running, exited != 0, code, sigd != 0, signum, {rep, 5}); if (rn > 0) cxhost_write_all(lv.client, rep, rn); close(lv.client); }
      resident_log(r, "pid %lld: %s %d after %.2f s", (long long)pid, exited ? "exit" : "signal", exited ? (int)code : sigd ? (int)signum : -1, std::chrono::duration<double>(std::chrono::steady_clock::now() - lv.began).count());
      r.live.erase(r.live.begin() + (std::ptrdiff_t)i); break;
    }
  }
}
int resident_main(const std::string &dir) {
  Resident r; r.dir = dir; r.image = drv_read_bytes(executable_path());
  r.limit = DRV_env_u64(drj_env("COAX_SERVE_MEMORY_MB"), 4096) << 20; r.idle = DRV_env_u64(drj_env("COAX_SERVE_IDLE"), 900);
  r.cap = std::max<uint64_t>(1, DRV_env_u64(drj_env("COAX_SERVE_JOBS"), available_cores())); r.timeout = DRV_env_u64(drj_env("COAX_SERVE_TIMEOUT"), 3600);
  cxhost_mkdir_p(dir.c_str(), 0700); const std::string sock_path = dir + "/s";
  if (r.image.empty() || serve_dir_of_image(r.image) != dir || (int32_t)sock_path.size() >= cxhost_unix_path_cap()) { fprintf(stderr, "coax serve: '%s' is not this compiler's resident directory\n", dir.c_str()); return 1; }
  if ((r.lock = cxhost_token_try_lock((dir + "/lock").c_str(), nullptr, 0)) < 0) return 0;
  resident_log_open(r, true);
  if ((r.listener = cxhost_unix_listen(sock_path.c_str())) < 0) { resident_log(r, "cannot listen at %s: %s", sock_path.c_str(), strerror(errno)); return 1; }
  if ((r.wake_fd = cxhost_resident_signals_init()) < 0) return 1;
  write_file(dir + "/pid", std::to_string((long long)getpid()) + "\n");
  const std::string own = executable_path();
  resident_log(r, "resident %lld of %s: memory limit %llu MiB, idle exit after %llu s, at most %llu requests at once, each at most %llu s", (long long)getpid(), own.c_str(), (unsigned long long)(r.limit >> 20), (unsigned long long)r.idle, (unsigned long long)r.cap, (unsigned long long)r.timeout);
  while (!r.stop) {
    std::vector<int32_t> fds = {r.listener, r.wake_fd}; const size_t first = fds.size();
    for (const auto &lv : r.live) { fds.push_back(lv.report); fds.push_back(lv.client); }
    const size_t waiters = fds.size(); for (const auto &w : r.waiting) fds.push_back(w.client);
    std::vector<uint8_t> rdy(fds.size(), 0); int32_t ready = cxhost_poll_in(fds.data(), rdy.data(), (int32_t)fds.size(), 1000);
    if (ready == -2) break;
    if (ready > 0 && rdy[1] && cxhost_resident_wake_drain()) r.stop = true;
    for (size_t i = 0; ready > 0 && i < r.live.size(); i++) if (r.live[i].report >= 0 && rdy[first + 2 * i]) resident_read(r, r.live[i]);
    const auto now = std::chrono::steady_clock::now();
    for (size_t i = 0; i < r.live.size(); i++) {
      auto &lv = r.live[i];
      if (lv.replied && lv.replied_at == std::chrono::steady_clock::time_point()) lv.replied_at = now;
      const uint64_t age_ms = (uint64_t)std::max<int64_t>(0, std::chrono::duration_cast<std::chrono::milliseconds>(now - lv.began).count());
      const uint64_t rep_ms = lv.replied ? (uint64_t)std::max<int64_t>(0, std::chrono::duration_cast<std::chrono::milliseconds>(now - lv.replied_at).count()) : 0;
      const int64_t wd = DRV_live_watchdog(lv.replied, lv.killed, age_ms, rep_ms, r.timeout);
      if (wd == 1) {
        resident_log(r, "pid %lld: still running after %llu s (COAX_SERVE_TIMEOUT); stopping it", (long long)lv.pid, (unsigned long long)r.timeout);
        if (lv.client >= 0) { uint8_t rep[5]; DRV_encode_done_timeout((uint32_t)r.timeout, {rep, 5}); cxhost_write_all(lv.client, rep, 5); close(lv.client); lv.client = -1; }
        r.timed_out++; lv.killed = true; kill(-lv.pid, SIGKILL); kill(lv.pid, SIGKILL); continue;
      }
      if (wd == 2) { resident_log(r, "pid %lld: replied 30 s ago and has not ended; stopping it", (long long)lv.pid); r.lingered++; lv.killed = true; kill(-lv.pid, SIGKILL); kill(lv.pid, SIGKILL); continue; }
      if (lv.killed || ready <= 0 || lv.client < 0 || !rdy[first + 2 * i + 1]) continue;
      if (lv.report >= 0) resident_read(r, lv);
      if (lv.client < 0) continue;
      int32_t pk = cxhost_peek_state(lv.client);
      if (pk > 0) { usleep(200); continue; }
      if (pk == 0) continue;
      resident_log(r, "pid %lld: its client left; stopping it", (long long)lv.pid);
      close(lv.client); lv.client = -1; lv.killed = true; kill(-lv.pid, SIGKILL); kill(lv.pid, SIGKILL);
    }
    for (size_t i = r.waiting.size(); ready > 0 && i-- > 0;) if (rdy[waiters + i]) {
      resident_log(r, "a waiting client left: %s", r.waiting[i].what.c_str()); close(r.waiting[i].client); close_streams3(r.waiting[i].streams);
      r.waiting.erase(r.waiting.begin() + (std::ptrdiff_t)i);
    }
    resident_reap(r);
    while (!r.waiting.empty() && r.live.size() < r.cap) { auto w = std::move(r.waiting.front()); r.waiting.erase(r.waiting.begin()); resident_start(r, w.client, w.streams, w.run, w.what); }
    if (ready > 0 && r.listener >= 0 && rdy[0]) resident_accept(r);
    if (!r.live.empty() || !r.waiting.empty()) r.active = now;
    const uint64_t idle_el = (uint64_t)std::max<int64_t>(0, std::chrono::duration_cast<std::chrono::seconds>(now - r.active).count());
    const uint64_t bin_el = (uint64_t)std::max<int64_t>(0, std::chrono::duration_cast<std::chrono::seconds>(now - r.binary_checked).count());
    const auto hk = DRV_housekeep(r.live.size(), r.waiting.size(), r.draining, idle_el, r.idle, bin_el);
    if (hk.exit_now) break;
    if (hk.check_binary) {
      r.binary_checked = now;
      if (!same_binary(r, own)) {
        if (r.live.empty() && r.waiting.empty()) break;
        resident_log(r, "its binary is gone or replaced: no new requests; leaving after %zu running and %zu waiting", r.live.size(), r.waiting.size());
        r.draining = true; close(r.listener); r.listener = -1; unlink(sock_path.c_str()); unlink((dir + "/pid").c_str()); close(r.lock); r.lock = -1;
      }
    }
  }
  for (const auto &lv : r.live) { kill(-lv.pid, SIGKILL); kill(lv.pid, SIGKILL); }
  for (auto &w : r.waiting) { uint8_t rep = 'R'; cxhost_write_all(w.client, &rep, 1); close(w.client); close_streams3(w.streams); }
  if (!r.draining) { unlink(sock_path.c_str()); unlink((dir + "/pid").c_str()); }
  resident_log(r, "resident %lld leaves after %llu requests", (long long)getpid(), (unsigned long long)r.requests);
  return 0;
}
bool serve_client_run(int argc, char **argv, int *status) {
  if (serve_state().request) return false;
  for (int fd = 0; fd < 3; fd++) if (fcntl(fd, F_GETFD) < 0) return false;
  const std::string exe = executable_path(), dir = serve_dir_for_exe(exe); if (dir.empty()) return false;
  int fd = cxhost_unix_connect((dir + "/s").c_str());
  if (fd < 0) { cxhost_spawn_daemon(exe.c_str(), dir.c_str()); return false; }
  std::error_code ec; const std::string cwd = std::filesystem::current_path(ec).string();
  if (ec) { close(fd); return false; }
  const mode_t mask = umask(0); umask(mask); errno = 0; const int prio = getpriority(PRIO_PROCESS, 0);
  const int32_t prio_val = errno == 0 ? (int32_t)prio : 0;
  std::vector<coax_string> av((size_t)argc), ev;
  for (int i = 0; i < argc; i++) av[(size_t)i] = {argv[i], (int64_t)strlen(argv[i])};
  for (char **e = environ; e && *e; e++) ev.push_back({*e, (int64_t)strlen(*e)});
  std::vector<uint8_t> payload;
  for (size_t cap = 4096;; cap *= 2) {
    payload.resize(cap);
    const auto er = DRV_encode_run_req(drv_sv(exe), drv_sv(cwd), (uint32_t)mask, prio_val, {av.data(), (int64_t)av.size()}, {ev.data(), (int64_t)ev.size()}, {payload.data(), (int64_t)cap});
    if (!er.overflow) { payload.resize((size_t)er.written); break; }
  }
  struct stat out_st; const bool out_file = fstat(1, &out_st) == 0 && S_ISREG(out_st.st_mode);
  const off_t out_at = out_file ? lseek(1, 0, SEEK_CUR) : -1;
  fflush(stdout); fflush(stderr); cxhost_set_sock_timeout(fd, 0, 5);
  uint8_t head[16], reply = 0; DRV_encode_head(1, payload.size(), {head, 16});
  bool sent = cxhost_send_head(fd, head, 1) && cxhost_write_all(fd, payload.data(), (int64_t)payload.size()) && cxhost_read_all(fd, &reply, 1);
  if (sent && reply == 'Q') { cxhost_set_sock_timeout(fd, 0, (int32_t)DRV_env_u64(drj_env("COAX_SERVE_WAIT"), 900)); sent = cxhost_read_all(fd, &reply, 1) != 0; }
  if (!sent || reply != 'A') { close(fd); return false; }
  cxhost_set_sock_timeout(fd, 0, 0); uint8_t go = 'G', done[5] = {};
  const bool ans = cxhost_write_all(fd, &go, 1) && cxhost_read_all(fd, done, 5); close(fd);
  const auto oc = DRV_decode_client_done(ans, {(const char *)done, 5}, SIGPIPE, SIGINT, SIGTERM, SIGHUP);
  if (oc.kind == 0) { *status = (int)oc.status; return true; }
  if (oc.kind == 1) { fprintf(stderr, "coax: stopped after %u s, the resident compiler's limit for one command (COAX_SERVE_TIMEOUT)\n", oc.timeout_sec); *status = 124; return true; }
  if (oc.kind == 2) { int s = (int)oc.signal_num; signal(s, SIG_DFL); raise(s); _exit(128 + s); }
  if (out_file && out_at >= 0 && ftruncate(1, out_at) == 0) lseek(1, out_at, SEEK_SET);
  fprintf(stderr, "coax: the resident compiler's request ended without a result; running the command again without it\n");
  return false;
}
int serve_ask(uint32_t kind) {
  const std::string dir = serve_dir_for_exe(executable_path());
  int fd = dir.empty() ? -1 : cxhost_unix_connect((dir + "/s").c_str());
  if (fd < 0) { puts("coax serve: no resident is running for this compiler"); return kind == 2 ? 1 : 0; }
  uint8_t head[16]; DRV_encode_head(kind, 0, {head, 16});
  if (!cxhost_send_head(fd, head, 0)) { close(fd); return 1; }
  char buf[1024]; ssize_t n; while ((n = read(fd, buf, sizeof(buf))) > 0) fwrite(buf, 1, (size_t)n, stdout);
  close(fd); if (kind == 3) puts("coax serve: stopped"); return 0;
}
}  // namespace
std::shared_ptr<const UnitLex> serve_find_unit(const std::string &text) {
  ServeState &s = serve_state(); if (!s.request && !s.local_memo) return nullptr;
  const uint64_t h = DRV_hash(drv_sv(text)); auto f = s.units.find(h);
  if (f != s.units.end()) for (const auto &e : f->second) if (e.unit->text == text) { if (s.request) { s.hits++; s.used.push_back(h); } return e.unit; }
  if (s.request) s.misses++;
  return nullptr;
}
void serve_seed_local_units(const Source *src) {
  if (!src) return;
  ServeState &s = serve_state(); s.local_memo = true;
  for (const auto &u : src->units) if (u && u->lexed) {
    auto &b = s.units[DRV_hash(drv_sv(u->lexed->text))]; bool have = false;
    for (const auto &e : b) if (e.unit->text == u->lexed->text) { have = true; break; }
    if (!have) b.push_back({u->lexed, 0});
  }
}
bool serve_find_const(const std::string &key, std::string *out) {
  ServeState &s = serve_state(); if (!s.request) return false;
  auto it = s.ct_blobs.find(key); if (it == s.ct_blobs.end()) return false;
  *out = it->second; return true;
}
void serve_keep_const(const std::string &key, const std::string &blob) {
  ServeState &s = serve_state(); if (s.request && !key.empty() && blob.size() <= (16u << 20) && !s.ct_blobs.count(key)) s.ct_fresh.emplace_back(key, blob);
}
static bool serve_find_cutoff(const std::string &key, std::string *out) {
  ServeState &s = serve_state(); if (!s.request) return false;
  auto it = s.cutoff_memo.find(key); if (it == s.cutoff_memo.end()) return false;
  *out = it->second; return true;
}
static void serve_keep_cutoff(const std::string &key, const std::string &val) {
  ServeState &s = serve_state(); if (s.request && !key.empty() && key.size() <= 4096 && val.size() <= (1u << 20) && !s.cutoff_memo.count(key)) s.cutoff_fresh.emplace_back(key, val);
}
void serve_watch_file(const std::string &canonical, const std::string &bytes, bool is_unit) {
  ServeState &s = serve_state(); if (!s.request || canonical.empty()) return;
  for (const auto &p : s.watched_paths) if (p == canonical) return;
  s.watched_paths.push_back(canonical); s.watched.push_back({{"", 0}, bytes.size(), DRV_hash(drv_sv(bytes))});
  if (is_unit) s.watched_units++;
}
void serve_record_header(const std::string &bytes) { ServeState &s = serve_state(); if (s.request) { s.captured_header = bytes; s.has_captured_header = true; } }
std::vector<std::shared_ptr<const PassedSkeleton>> serve_passed(const std::string &entry) {
  ServeState &s = serve_state(); if (!s.request) return {};
  auto f = s.passed.find(entry); return f == s.passed.end() ? std::vector<std::shared_ptr<const PassedSkeleton>>() : f->second.last;
}
void serve_keep_passed(const std::string &entry, const std::shared_ptr<const PassedSkeleton> &p) { ServeState &s = serve_state(); if (s.request && p) s.passed_fresh.push_back({entry, p}); }
bool serve_request() { return serve_state().request; }
void serve_answered() { serve_state().answered = true; }
void serve_detach() { ServeState &s = serve_state(); s.request = false; s.report = -1; s.client = -1; }
void serve_keep_unit(const std::shared_ptr<const UnitLex> &u) { ServeState &s = serve_state(); if (s.request && u && !u->queued) { u->queued = true; s.fresh.push_back(u); } }
static const std::string &serve_executable() { return serve_state().executable; }
static const std::string &serve_compiler() { return serve_state().compiler; }
static void serve_compiler_known(const std::string &sha) { ServeState &s = serve_state(); if (s.request && s.compiler.empty() && sha.size() == 64) { s.compiler = sha; s.compiler_fresh = true; } }
static bool serve_main(int argc, char **argv, int *status) {
  std::vector<coax_string> av((size_t)std::max(0, argc));
  for (int i = 0; i < argc; i++) av[(size_t)i] = {argv[i], (int64_t)strlen(argv[i])};
  const char *env = getenv("COAX_SERVE");
  const auto act = DRV_parse_cli({av.data(), (int64_t)av.size()}, env && DRV_is_off({env, (int64_t)strlen(env)}));
  if (act.kind == 0) return false;
  if (act.kind == 1) return serve_client_run(argc, argv, status);
  if (act.kind == 2) { fprintf(stderr, "coax serve: off (COAX_SERVE=0, or the build-only stage0)\n"); *status = 1; return true; }
  if (act.kind == 3) { *status = resident_main(drv_str(act.arg)); return true; }
  if (act.kind == 4 || act.kind == 5) { *status = serve_ask(act.kind == 4 ? 2 : 3); return true; }
  if (act.kind == 6) {
    const std::string exe = executable_path(), dir = serve_dir_for_exe(exe);
    if (dir.empty()) { fprintf(stderr, "coax serve: nowhere to keep a resident (set HOME or COAX_SERVE_DIR)\n"); *status = 1; }
    else { cxhost_spawn_daemon(exe.c_str(), dir.c_str()); printf("coax serve: started in %s\n", dir.c_str()); *status = 0; }
    return true;
  }
  fprintf(stderr, "usage: coax serve [status|start|stop]\n"); *status = 2; return true;
}
#endif
}  // namespace coax

int main(int argc, char **argv) {
  (void)cxhost_clock_monotonic();
#ifndef COAX_BOOTSTRAP_IMPORTER
  if (argc >= 2 && argv[1]) {
    const std::string_view c(argv[1]);
    const int64_t dr_k = DR_classify_cmd({c.data(), (int64_t)c.size()});
    const int64_t cpp_k = c == "check" ? 1 : (c == "build" || c == "lib" || c == "header") ? 2 : c == "run" ? 3
                        : c == "test" ? 4 : c == "mutate" ? 5 : c == "deps" ? 6 : c == "verify-codegen" ? 7
                        : (c == "c" || c == "cuda" || c == "metal-compute" || c == "metal" || c == "wgsl" || c == "spirv") ? 8 : 0;
    if (dr_k != cpp_k) { fprintf(stderr, "coax: DR_classify_cmd lockstep mismatch\n"); abort(); }
  }
#endif
  int status = 0;
  if (coax::serve_main(argc, argv, &status)) return status;
  status = coax::finish_profile(coax::main_impl(argc, argv));
  if (status != 0) coax::report_stale_compiler();
  return status;
}
