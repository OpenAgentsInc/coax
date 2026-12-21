// Exercise the #authority Coax evaluator's aggregate owner and allocator under ASan/UBSan (R25, #34).
#define main coax_driver_main
#include "../src/main.cpp"
#undef main
#include <cassert>

namespace {
using namespace coax;

static TypeInfo g_view_u8, g_arr_u8, g_outer_arr;

static EvalArena *init_ag_file(File *file) {
  auto inp = std::make_shared<CheckInput>();
  std::vector<Type> tys = {
      &T_INVALID, &T_VOID, &T_BOOL, &T_STRING, &T_UNTYPED_INT, &T_UNTYPED_FLOAT,
      &T_F32, &T_F64, &T_S8, &T_S16, &T_S32, &T_S64, &T_U8, &T_U16, &T_U32, &T_U64};
  g_view_u8.ck_id = 16; g_view_u8.kind = TypeKind::view; g_view_u8.elem = &T_U8; g_view_u8.name = "[]u8";
  g_arr_u8.ck_id = 17; g_arr_u8.kind = TypeKind::array; g_arr_u8.elem = &T_U8; g_arr_u8.length = 8; g_arr_u8.name = "[8]u8";
  g_outer_arr.ck_id = 18; g_outer_arr.kind = TypeKind::array; g_outer_arr.elem = &g_arr_u8; g_outer_arr.length = 1; g_outer_arr.name = "[1][8]u8";
  tys.push_back(&g_view_u8);
  tys.push_back(&g_arr_u8);
  tys.push_back(&g_outer_arr);
  inp->type_objects = tys;
  inp->ag_types.resize(tys.size());
  for (size_t i = 0; i < tys.size(); i++) {
    auto &at = inp->ag_types[i];
    at.kind = (uint8_t)tys[i]->kind;
    at.bits = tys[i]->bits;
    at.is_signed = tys[i]->is_signed;
    at.elem = tys[i]->elem ? tys[i]->elem->ck_id : 0;
    at.length = tys[i]->length;
    at.name = {tys[i]->name.data(), (int64_t)tys[i]->name.size()};
  }
  inp->objects.resize(8, nullptr);
  inp->ag_nodes.resize(8);
  file->check_input = std::move(inp);
  ag_push_file(file);
  return ensure_eval_arena(file);
}

struct StorageRef {
  File *f = nullptr;
  EvalArena *a = nullptr;
  int64_t sid = 0;
  StorageRef() = default;
  StorageRef(File *f_, EvalArena *a_, int64_t s_) : f(f_), a(a_), sid(s_) {}
  StorageRef(const StorageRef &o) : f(o.f), a(o.a), sid(o.sid) {
    if (a && sid > 0) EVE_mem_inc_storage_c({a->storages.data(), (int64_t)a->storages.size()}, sid);
  }
  StorageRef(StorageRef &&o) noexcept : f(o.f), a(o.a), sid(o.sid) { o.sid = 0; }
  StorageRef &operator=(const StorageRef &o) {
    if (this == &o) return *this;
    reset();
    f = o.f; a = o.a; sid = o.sid;
    if (a && sid > 0) EVE_mem_inc_storage_c({a->storages.data(), (int64_t)a->storages.size()}, sid);
    return *this;
  }
  StorageRef &operator=(StorageRef &&o) noexcept {
    if (this == &o) return *this;
    reset();
    f = o.f; a = o.a; sid = o.sid; o.sid = 0;
    return *this;
  }
  ~StorageRef() { reset(); }
  void reset() {
    if (a && sid > 0) {
      EVE_mem_dec_storage_c({&a->evm, 1}, {a->storages.data(), (int64_t)a->storages.size()},
                            {a->slots_buf.data(), (int64_t)a->slots_buf.size()},
                            {a->strs.data(), (int64_t)a->strs.size()}, sid);
      if (f && f->ct_memory) a->sync_to_ct_memory(f->ct_memory.get(), f);
    }
    sid = 0;
  }
  uint64_t capacity() const { return sid > 0 ? (uint64_t)a->storages[(size_t)sid].cap : 0; }
  bool empty() const { return sid <= 0 || a->storages[(size_t)sid].len == 0; }
  void reserve(size_t n) {
    a->sync_from_ct_memory(f->ct_memory.get());
    const int64_t rc = EVE_mem_reserve_c({&a->evm, 1}, {a->storages.data(), (int64_t)a->storages.size()},
                                         {a->slots_buf.data(), (int64_t)a->slots_buf.size()},
                                         {a->ht.data(), (int64_t)a->ht.size()}, sid, (int64_t)n);
    a->sync_to_ct_memory(f->ct_memory.get(), f);
    if (rc != 0) throw CtLimit{"value slots", f->ct_memory->slots + (uint64_t)n, f->ct_memory->slot_limit};
  }
  void resize_zero(int64_t n, int64_t elem_tid = 12) {
    a->sync_from_ct_memory(f->ct_memory.get());
    const int64_t rc = EVE_mem_resize_zero_c({&a->evm, 1}, {a->storages.data(), (int64_t)a->storages.size()},
                                             {a->slots_buf.data(), (int64_t)a->slots_buf.size()},
                                             {a->ht.data(), (int64_t)a->ht.size()}, sid, n, elem_tid);
    a->sync_to_ct_memory(f->ct_memory.get(), f);
    if (rc != 0) throw CtLimit{"value slots", f->ct_memory->slots + (uint64_t)n, f->ct_memory->slot_limit};
  }
  void push_view(int64_t target_sid, int64_t tid = 16) {
    a->sync_from_ct_memory(f->ct_memory.get());
    coax_t_EVM_Val v{};
    v.type = tid;
    v.agg_id = target_sid;
    const int64_t rc = EVE_mem_push_c({&a->evm, 1}, {a->storages.data(), (int64_t)a->storages.size()},
                                      {a->slots_buf.data(), (int64_t)a->slots_buf.size()},
                                      {a->strs.data(), (int64_t)a->strs.size()},
                                      {a->ht.data(), (int64_t)a->ht.size()}, sid, v);
    a->sync_to_ct_memory(f->ct_memory.get(), f);
    if (rc != 0) throw CtLimit{"value slots", f->ct_memory->slots + 1, f->ct_memory->slot_limit};
  }
};

static StorageRef make_storage(File *f, EvalArena *a, Loc origin = {1, 1, 1}) {
  a->sync_from_ct_memory(f->ct_memory.get());
  const int64_t sid = EVE_mem_new_storage_c({&a->evm, 1}, {a->storages.data(), (int64_t)a->storages.size()},
                                            {a->ht.data(), (int64_t)a->ht.size()}, loc_to_ag_loc(origin), 0);
  a->sync_to_ct_memory(f->ct_memory.get(), f);
  if (sid < 1) throw CtLimit{"arrays and structs", f->ct_memory->containers + 1, f->ct_memory->container_limit};
  return StorageRef(f, a, sid);
}

struct StrRef {
  File *f = nullptr;
  EvalArena *a = nullptr;
  int64_t sid = 0;
  StrRef(File *f_, EvalArena *a_, size_t n) : f(f_), a(a_) {
    a->sync_from_ct_memory(f->ct_memory.get());
    sid = EVE_mem_new_str_c({&a->evm, 1}, {a->strs.data(), (int64_t)a->strs.size()},
                            {a->str_bytes.data(), (int64_t)a->str_bytes.size()}, (int64_t)n);
    a->sync_to_ct_memory(f->ct_memory.get(), f);
    if (sid < 1) throw CtStringLimit{};
  }
  ~StrRef() { reset(); }
  void reset() {
    if (a && sid > 0) {
      EVE_mem_dec_str_c({&a->evm, 1}, {a->strs.data(), (int64_t)a->strs.size()}, sid);
      if (f && f->ct_memory) a->sync_to_ct_memory(f->ct_memory.get(), f);
    }
    sid = 0;
  }
};
}  // namespace

int main() {
  using namespace coax;
  File file;
  EvalArena *arena = init_ag_file(&file);
  auto memory = file.ct_memory;
  {
    auto owner = make_storage(&file, arena);
    owner.reserve(20);
    assert(memory->slots == owner.capacity() && memory->containers == 1);
    auto view = owner;
    owner.reset();
    assert(memory->slots == view.capacity() && memory->containers == 1);
    view.reset();
    assert(memory->slots == 0 && memory->containers == 0);
  }
  {
    auto full = make_storage(&file, arena);
    full.reserve(CtMemory::max_slots());
    assert(memory->slots == CtMemory::max_slots());
    auto another = make_storage(&file, arena);
    try { another.reserve(1); assert(false); } catch (const CtLimit &) {}
    assert(memory->slots == CtMemory::max_slots() && another.empty());
  }
  assert(memory->slots == 0 && memory->containers == 0);
  {
    memory->slot_limit = 1000;
    memory->container_limit = 100;
    auto retained = make_storage(&file, arena, {2, 1, 10});
    retained.reserve(80);
    StrRef retained_string(&file, arena, 12);
    {
      auto transient = make_storage(&file, arena, {3, 1, 20});
      transient.reserve(120);
      StrRef transient_string(&file, arena, 40);
      assert(memory->peak_slots >= 200);
    }
    memory->slot_limit = 100;
    memory->container_limit = 10;
    memory->reset_peaks();
    assert(memory->slots == 80 && memory->peak_slots == 80);
    assert(memory->containers == 1 && memory->peak_containers == 1);
    assert(memory->string_peak_bytes == 12 && memory->string_bytes == 12);
    assert(memory->at_peak_slots == 80 && !memory->at_peak.empty());
    assert(memory->at_failure.empty() && memory->snapshot_from == 0);
    try { retained.reserve(110); assert(false); } catch (const CtLimit &) {}
    assert(memory->slots == 80 && !memory->at_failure.empty());
    retained.reset();
    retained_string.reset();
    memory->slot_limit = CtMemory::max_slots();
    memory->container_limit = CtMemory::max_containers();
    memory->reset_peaks();
    assert(memory->peak_slots == 0 && memory->peak_containers == 0);
    assert(memory->string_peak_bytes == 0);
    assert(memory->at_peak.empty() && memory->at_peak_slots == 0 && memory->at_failure.empty());
  }
  {
    std::vector<StorageRef> all;
    all.reserve(CtMemory::max_containers());
    for (uint64_t i = 0; i < CtMemory::max_containers(); ++i) all.push_back(make_storage(&file, arena));
    try { auto extra = make_storage(&file, arena); (void)extra; assert(false); } catch (const CtLimit &) {}
    assert(memory->containers == CtMemory::max_containers());
    all.pop_back();
    auto extra = make_storage(&file, arena);
    assert(memory->containers == CtMemory::max_containers());
  }
  assert(memory->slots == 0 && memory->containers == 0);
  for (uint64_t i = 0; i < CtMemory::max_containers() * 3; ++i) {
    auto ephemeral = make_storage(&file, arena);
  }
  assert(arena->evm.live_count == 0 && arena->evm.live_head == 0);
  assert(memory->slots == 0 && memory->containers == 0);
  // 50,000-node view chain: iterative scope release without host stack recursion.
  {
    StorageRef chain;
    for (int i = 0; i < 50000; ++i) {
      auto next = make_storage(&file, arena);
      next.push_view(chain.sid, 16);
      chain = std::move(next);
    }
    assert(memory->containers == 50000);
    chain.reset();
    assert(memory->containers == 0 && memory->slots == 0);
    assert(arena->evm.pending_head == 0);
  }
  // 50,000-node view cycle reclaimed by File teardown after external owners die.
  {
    std::shared_ptr<CtMemory> retained;
    int64_t first_sid = 0;
    {
      File cyclic;
      EvalArena *ca = init_ag_file(&cyclic);
      retained = cyclic.ct_memory;
      auto first = make_storage(&cyclic, ca);
      first_sid = first.sid;
      auto chain = first;
      for (int i = 1; i < 50000; ++i) {
        auto next = make_storage(&cyclic, ca);
        next.push_view(chain.sid, 16);
        chain = std::move(next);
      }
      first.push_view(chain.sid, 16);
      first.reset();
      chain.reset();
      assert(ca->storages[(size_t)first_sid].rc > 0 && retained->containers == 50000);
    }
    assert(retained->arena->storages[(size_t)first_sid].rc == 0);
    assert(retained->containers == 0 && retained->slots == 0 && retained->arena->evm.pending_head == 0);
  }
  // Nested aggregate clone + partial-clone OOM rollback + 1-node self-cycle.
  {
    auto outer = make_storage(&file, arena);
    auto inner = make_storage(&file, arena);
    inner.resize_zero(8, 12);
    outer.push_view(inner.sid, 17);
    coax_t_EVM_Val outer_v{}; outer_v.type = 18; outer_v.agg_id = outer.sid;
    const auto before = memory->slots;
    EvalScratch sc;
    {
      coax_t_EVE_State st = sc.make_state(&file, arena, CB_default_steps(), CB_traversal_limit(), true, false);
      coax_t_EVM_Val copy = EVE_test_clone_c(file_ag_nodes(&file), file_ag_types(&file), {&st, 1}, outer_v);
      arena->sync_to_ct_memory(memory.get(), &file);
      assert(!st.failed && memory->slots > before && copy.agg_id != outer.sid);
      assert(arena->slots_buf[(size_t)arena->storages[(size_t)copy.agg_id].off].agg_id != inner.sid);
      EVE_test_drop_val_c({&st, 1}, copy);
      arena->sync_to_ct_memory(memory.get(), &file);
    }
    assert(memory->slots == before);
    {
      auto filler = make_storage(&file, arena);
      filler.reserve(CtMemory::max_slots() - memory->slots - 1);
      const auto occupied = memory->slots;
      coax_t_EVE_State st = sc.make_state(&file, arena, CB_default_steps(), CB_traversal_limit(), true, false);
      coax_t_EVM_Val copy = EVE_test_clone_c(file_ag_nodes(&file), file_ag_types(&file), {&st, 1}, outer_v);
      arena->sync_to_ct_memory(memory.get(), &file);
      assert(st.failed && st.limit_kind == 4 && copy.agg_id == 0);
      assert(memory->slots == occupied);
    }
  }
  {
    std::shared_ptr<CtMemory> retained;
    int64_t sid = 0;
    {
      File cyclic;
      EvalArena *ca = init_ag_file(&cyclic);
      retained = cyclic.ct_memory;
      auto s = make_storage(&cyclic, ca);
      sid = s.sid;
      s.push_view(sid, 16);
      s.reset();
      assert(ca->storages[(size_t)sid].rc > 0);
    }
    assert(retained->arena->storages[(size_t)sid].rc == 0 && retained->slots == 0 && retained->containers == 0);
  }
  for (bool succeeds : {true, false}) {
    char path[] = "/tmp/coax-authority-storage-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    std::string text = "#authority; answer :: ()->int #effects(all) {return 4;} "
        "#test \"large\" {words:[1572865]u8; words[1572864]=7; "
        "#assert words[1572864]==7 && answer()==" + std::string(succeeds ? "4" : "5") + ";} main :: () {}";
    assert(write(fd, text.data(), text.size()) == (ssize_t)text.size());
    assert(close(fd) == 0);
    Source source;
    Arena host_arena;
    File checked;
    EmitOptions options;
    const bool was_quiet = g_quiet_errors;
    g_quiet_errors = true;
    g_error_count = 0;
    assert(front_end(path, &source, &host_arena, &checked, options, 1, false, false, nullptr));
    const auto slots = checked.ct_memory->slot_limit, containers = checked.ct_memory->container_limit;
    assert(slots == CB_slot_limit() && containers == CB_container_limit());
    assert(run_compilation_checks(&checked) == succeeds);
    assert(checked.ct_memory->slot_limit == slots && checked.ct_memory->container_limit == containers);
    assert(checked.ct_memory->peak_slots == checked.ct_memory->slots);
    assert(checked.ct_memory->peak_containers == checked.ct_memory->containers);
    assert(checked.ct_memory->string_peak_bytes == checked.ct_memory->string_bytes);
    g_error_count = 0;
    g_quiet_errors = was_quiet;
    assert(unlink(path) == 0);
  }
  return 0;
}
