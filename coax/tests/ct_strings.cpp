// Exercise #authority compile-time string ownership and accounting under ASan/UBSan (R25, #34).
#define main coax_driver_main
#include "../src/main.cpp"
#undef main
#include <cassert>

namespace {
using namespace coax;

struct StringEnv {
  TypeInfo view_u8, rec_arr, opt_text, text_choice, opt_choice, opt_union, nested_opt, arr_int, struct_ty;
  UnionVariant tv[2], ov[2];
  UnionDecl text_decl, opt_decl;
  Expr cast_e, frozen_e, saved_rec_e, orig_e, init_e, marker_e;
  Field fld;
  StructDecl sdecl;
  StructDecl *sdp = nullptr;

  EvalArena *setup(File *file) {
    auto inp = std::make_shared<CheckInput>();
    view_u8.ck_id = 16; view_u8.kind = TypeKind::view; view_u8.elem = &T_U8; view_u8.name = "[]u8";
    rec_arr.ck_id = 17; rec_arr.kind = TypeKind::array; rec_arr.elem = &T_STRING; rec_arr.length = 1; rec_arr.name = "[1]string";
    opt_text.ck_id = 18; opt_text.kind = TypeKind::optional; opt_text.elem = &T_STRING; opt_text.name = "string?"; opt_text.sum_default = 0;
    tv[0] = {{"empty", 5}, {}, nullptr, &T_VOID, 0};
    tv[1] = {{"text", 4}, {}, nullptr, &T_STRING, 1};
    text_decl.ck_id = 2; text_decl.name = {"TextChoice", 10}; text_decl.variants = {tv, 2};
    text_choice.ck_id = 19; text_choice.kind = TypeKind::union_; text_choice.name = "TextChoice"; text_choice.union_decl = &text_decl; text_decl.type = &text_choice;
    opt_choice.ck_id = 20; opt_choice.kind = TypeKind::optional; opt_choice.elem = &text_choice; opt_choice.name = "TextChoice?"; opt_choice.sum_default = 0;
    ov[0] = {{"empty", 5}, {}, nullptr, &T_VOID, 0};
    ov[1] = {{"text", 4}, {}, nullptr, &opt_text, 1};
    opt_decl.ck_id = 5; opt_decl.name = {"OptionalChoice", 14}; opt_decl.variants = {ov, 2};
    opt_union.ck_id = 21; opt_union.kind = TypeKind::union_; opt_union.name = "OptionalChoice"; opt_union.union_decl = &opt_decl; opt_decl.type = &opt_union;
    nested_opt.ck_id = 22; nested_opt.kind = TypeKind::optional; nested_opt.elem = &opt_text; nested_opt.name = "string??"; nested_opt.sum_default = 0;
    arr_int.ck_id = 23; arr_int.kind = TypeKind::array; arr_int.elem = T_INT; arr_int.length = 1; arr_int.name = "[1]int";
    sdecl.ck_id = 12; sdecl.name = {"S", 1}; sdecl.fields = {&fld, 1};
    struct_ty.ck_id = 24; struct_ty.kind = TypeKind::struct_; struct_ty.name = "S"; struct_ty.struct_decl = &sdecl; sdecl.type = &struct_ty;

    std::vector<Type> tys = {
        &T_INVALID, &T_VOID, &T_BOOL, &T_STRING, &T_UNTYPED_INT, &T_UNTYPED_FLOAT,
        &T_F32, &T_F64, &T_S8, &T_S16, &T_S32, &T_S64, &T_U8, &T_U16, &T_U32, &T_U64,
        &view_u8, &rec_arr, &opt_text, &text_choice, &opt_choice, &opt_union, &nested_opt, &arr_int, &struct_ty};
    inp->type_objects = tys;
    inp->ag_types.resize(tys.size());
    for (size_t i = 0; i < tys.size(); i++) {
      auto &at = inp->ag_types[i];
      at.kind = (uint8_t)tys[i]->kind;
      at.bits = tys[i]->bits;
      at.is_signed = tys[i]->is_signed;
      at.elem = tys[i]->elem ? tys[i]->elem->ck_id : 0;
      at.length = tys[i]->length;
      at.sum_default = tys[i]->sum_default;
      if (i == 19) at.decl = 2;
      if (i == 21) at.decl = 5;
      if (i == 24) at.decl = 12;
      at.name = {tys[i]->name.data(), (int64_t)tys[i]->name.size()};
    }

    inp->objects.resize(20, nullptr);
    inp->ag_nodes.resize(20);
    for (auto &an : inp->ag_nodes) { an.ct_id = -1; an.old_index = -1; }
    // Union 2: variants 3 (void), 4 (string); Union 5: variants 6 (void), 7 (opt_text)
    inp->ag_nodes[2].kind = 77; inp->ag_nodes[2].head = 3;
    inp->ag_nodes[3].kind = 78; inp->ag_nodes[3].type = 1; inp->ag_nodes[3].value = 0; inp->ag_nodes[3].next = 4;
    inp->ag_nodes[4].kind = 78; inp->ag_nodes[4].type = 3; inp->ag_nodes[4].value = 1;
    inp->ag_nodes[5].kind = 77; inp->ag_nodes[5].head = 6;
    inp->ag_nodes[6].kind = 78; inp->ag_nodes[6].type = 1; inp->ag_nodes[6].value = 0; inp->ag_nodes[6].next = 7;
    inp->ag_nodes[7].kind = 78; inp->ag_nodes[7].type = 18; inp->ag_nodes[7].value = 1;
    // 8: cast(string) expr; 9: frozen_e (#run); 10: saved_rec_e (#run); 11: orig_e (binary); 12..14: struct S + field + init
    cast_e.ck_id = 8; cast_e.kind = ExprKind::cast; cast_e.type = &T_STRING; inp->objects[8] = &cast_e;
    inp->ag_nodes[8].kind = 30; inp->ag_nodes[8].type = 3;
    frozen_e.ck_id = 9; frozen_e.kind = ExprKind::run; inp->objects[9] = &frozen_e;
    inp->ag_nodes[9].kind = 24; inp->ag_nodes[9].type = 3;
    saved_rec_e.ck_id = 10; saved_rec_e.kind = ExprKind::run; inp->objects[10] = &saved_rec_e;
    inp->ag_nodes[10].kind = 24; inp->ag_nodes[10].type = 17;
    orig_e.ck_id = 11; orig_e.kind = ExprKind::binary; orig_e.type = T_INT;
    orig_e.lhs = orig_e.rhs = orig_e.third = &marker_e; orig_e.int_value = 73; inp->objects[11] = &orig_e;
    inp->ag_nodes[11].kind = 23; inp->ag_nodes[11].type = 11; inp->ag_nodes[11].a = 1; inp->ag_nodes[11].b = 1; inp->ag_nodes[11].c = 1;

    init_e.ck_id = 14; init_e.kind = ExprKind::ct_value; init_e.type = &arr_int; inp->objects[14] = &init_e;
    fld.type = &arr_int; fld.init = &init_e;
    inp->objects[12] = &sdecl;
    inp->ag_nodes[12].kind = 66; inp->ag_nodes[12].type = 24; inp->ag_nodes[12].head = 13;
    inp->ag_nodes[13].kind = 69; inp->ag_nodes[13].type = 23; inp->ag_nodes[13].b = 14;
    inp->ag_nodes[14].kind = 33; inp->ag_nodes[14].type = 23; inp->ag_nodes[14].ct_id = 0;

    sdp = &sdecl;
    file->structs = {&sdp, 1};
    file->check_input = std::move(inp);
    ag_push_file(file);
    return ensure_eval_arena(file);
  }
};
}  // namespace

int main() {
  using namespace coax;
  StringEnv env;
  File file;
  EvalArena *arena = env.setup(&file);
  auto memory = file.ct_memory;
  EvalScratch sc;
  coax_t_EVE_State st = sc.make_state(&file, arena, CB_default_steps(), CB_traversal_limit(), true, false);
  auto nodes = file_ag_nodes_mut(&file);
  auto types = file_ag_types(&file);

  const int64_t in_sid = EVE_mem_new_storage_c({&arena->evm, 1}, st.storages, st.ht, {}, 0);
  assert(in_sid > 0);
  assert(EVE_mem_resize_zero_c({&arena->evm, 1}, st.storages, st.slots_buf, st.ht, in_sid, 1024, 12) == 0);
  for (int64_t i = 0; i < 1024; ++i) arena->slots_buf[(size_t)(arena->storages[(size_t)in_sid].off + i)].bits = (uint64_t)(i & 255);
  arena->sync_to_ct_memory(memory.get(), &file);
  coax_t_EVM_Val input{}; input.type = 16; input.agg_id = in_sid; input.count = 1024;
  const auto start = memory->string_bytes;

  auto share = [](coax_t_EVE_State &s, coax_t_EVM_Val v) {
    if (v.agg_id > 0) EVE_mem_inc_storage_c(s.storages, v.agg_id);
    return v;
  };

  // cast(string) borrows []u8 without allocating CtString bytes or string_work.
  for (int i = 0; i < 5000; ++i) {
    coax_t_EVM_Val s = EVE_test_do_cast_c({nodes.data, nodes.count}, types, {&st, 1}, 8, share(st, input));
    assert(memory->string_bytes == start && st.string_work == 0);
    assert(s.agg_id == in_sid && s.count == 1024 && EVE_test_text_byte_c({nodes.data, nodes.count}, {&st, 1}, s, 255) == 255);
    EVE_test_drop_val_c({&st, 1}, s);
  }
  input.count = 0;
  {
    coax_t_EVM_Val empty = EVE_test_do_cast_c({nodes.data, nodes.count}, types, {&st, 1}, 8, share(st, input));
    assert(empty.count == 0 && memory->string_bytes == start);
    EVE_test_drop_val_c({&st, 1}, empty);
  }
  input.count = 1024;
  coax_t_EVM_Val first = EVE_test_do_cast_c({nodes.data, nodes.count}, types, {&st, 1}, 8, share(st, input));
  coax_t_EVM_Val slice = share(st, first); slice.offset += 1; --slice.count;
  arena->slots_buf[(size_t)(arena->storages[(size_t)in_sid].off + 1)].bits = 42;
  assert(EVE_test_text_byte_c({nodes.data, nodes.count}, {&st, 1}, first, 1) == 42);
  assert(EVE_test_text_byte_c({nodes.data, nodes.count}, {&st, 1}, slice, 0) == 42);

  // Freezing a borrowed string takes one snapshot (1024 bytes incl. NUL) unaffected by later writes.
  EVE_test_freeze_c(nodes, types, {&st, 1}, 9, slice, {});
  arena->sync_to_ct_memory(memory.get(), &file);
  arena->sync_ast_after_eval(&file);
  arena->slots_buf[(size_t)(arena->storages[(size_t)in_sid].off + 1)].bits = 1;
  EVE_test_drop_val_c({&st, 1}, first);
  EVE_test_drop_val_c({&st, 1}, slice);
  assert(memory->string_bytes == start + 1024 && st.string_work == 1024);
  assert(env.frozen_e.kind == ExprKind::string_lit && env.frozen_e.text.count == 1023 && (unsigned char)env.frozen_e.text.data[0] == 42);

  // Snapshot admission up to exact CB_string_work_limit() boundary, then refusal.
  st.string_work = 0;
  coax_t_EVM_Val borrowed = EVE_test_do_cast_c({nodes.data, nodes.count}, types, {&st, 1}, 8, share(st, input));
  while (CB_admit(st.string_work, 1025, CB_string_work_limit())) {
    coax_t_EVM_Val tmp = EVE_test_snapshot_c({nodes.data, nodes.count}, {&st, 1}, borrowed);
    assert(!st.failed);
    EVE_test_drop_val_c({&st, 1}, tmp);
  }
  const auto remaining = CB_string_work_limit() - st.string_work;
  if (remaining) {
    coax_t_EVM_Val part = borrowed; part.count = (int64_t)remaining - 1;
    coax_t_EVM_Val tmp = EVE_test_snapshot_c({nodes.data, nodes.count}, {&st, 1}, part);
    assert(!st.failed);
    EVE_test_drop_val_c({&st, 1}, tmp);
  }
  arena->sync_to_ct_memory(memory.get(), &file);
  assert(st.string_work == CB_string_work_limit());
  (void)EVE_test_snapshot_c({nodes.data, nodes.count}, {&st, 1}, borrowed);
  arena->sync_to_ct_memory(memory.get(), &file);
  assert(st.failed && st.limit_kind == 3 && memory->string_bytes == start + 1024);

  // Live string limit refusal and rollback.
  st.failed = false; st.limit_kind = 0; st.string_work = 0; st.text_pos = 0;
  const auto live = memory->string_bytes;
  {
    const int64_t fill_str = EVE_mem_new_str_c({&arena->evm, 1}, st.strs, st.str_bytes, (int64_t)(CB_string_live_limit() - live));
    assert(fill_str > 0);
    arena->sync_to_ct_memory(memory.get(), &file);
    assert(memory->string_bytes == CB_string_live_limit());
    (void)EVE_test_snapshot_c({nodes.data, nodes.count}, {&st, 1}, borrowed);
    arena->sync_to_ct_memory(memory.get(), &file);
    assert(st.failed && st.limit_kind == 3 && memory->string_bytes == CB_string_live_limit());
    EVE_mem_dec_str_c({&arena->evm, 1}, st.strs, fill_str);
    arena->sync_to_ct_memory(memory.get(), &file);
  }
  assert(memory->string_bytes == live);
  st.failed = false; st.limit_kind = 0; st.text_pos = 0;

  // Frozen record [1]string owns snapshots of borrowed strings inside it.
  {
    const int64_t box_sid = EVE_mem_new_storage_c({&arena->evm, 1}, st.storages, st.ht, {}, 0);
    coax_t_EVM_Val b3 = EVE_test_do_cast_c({nodes.data, nodes.count}, types, {&st, 1}, 8, share(st, input));
    b3.count = 3;
    assert(EVE_mem_push_c({&arena->evm, 1}, st.storages, st.slots_buf, st.strs, st.ht, box_sid, b3) == 0);
    EVE_test_drop_val_c({&st, 1}, b3);
    coax_t_EVM_Val boxed{}; boxed.type = 17; boxed.agg_id = box_sid;
    EVE_test_freeze_c(nodes, types, {&st, 1}, 10, boxed, {});
    EVE_test_drop_val_c({&st, 1}, boxed);
    arena->sync_to_ct_memory(memory.get(), &file);
    arena->sync_ast_after_eval(&file);
    arena->slots_buf[(size_t)arena->storages[(size_t)in_sid].off].bits = 'z';
    assert(env.saved_rec_e.kind == ExprKind::ct_value && !(*env.saved_rec_e.ct->agg)[0].agg &&
           str_eq((*env.saved_rec_e.ct->agg)[0].s, Str{"\0\1\2", 3}));
  }

  // Nested sums (5 modes), unit variants, and invalid sum tag refusal.
  for (int mode = 0; mode < 5; ++mode) {
    StringEnv senv;
    File sum_file;
    EvalArena *sa = senv.setup(&sum_file);
    EvalScratch ssc;
    coax_t_EVE_State sst = ssc.make_state(&sum_file, sa, CB_default_steps(), CB_traversal_limit(), true, false);
    auto snodes = file_ag_nodes_mut(&sum_file);
    auto stypes = file_ag_types(&sum_file);
    const int64_t bsid = EVE_mem_new_storage_c({&sa->evm, 1}, sst.storages, sst.ht, {}, 0);
    for (uint8_t ch : {'A', 'B', 'C', 'D'}) {
      coax_t_EVM_Val cv{}; cv.type = 12; cv.bits = ch;
      assert(EVE_mem_push_c({&sa->evm, 1}, sst.storages, sst.slots_buf, sst.strs, sst.ht, bsid, cv) == 0);
    }
    coax_t_EVM_Val bv{}; bv.type = 16; bv.agg_id = bsid; bv.count = 4;
    coax_t_EVM_Val txt = EVE_test_do_cast_c({snodes.data, snodes.count}, stypes, {&sst, 1}, 8, share(sst, bv));
    txt.offset = 1; txt.count = 2;
    coax_t_EVM_Val active{};
    if (mode == 0) active = EVE_test_sum_val_c({snodes.data, snodes.count}, stypes, {&sst, 1}, 18, 1, txt, {});
    if (mode == 1) active = EVE_test_sum_val_c({snodes.data, snodes.count}, stypes, {&sst, 1}, 19, 1, txt, {});
    if (mode == 2) active = EVE_test_sum_val_c({snodes.data, snodes.count}, stypes, {&sst, 1}, 20, 1,
                                               EVE_test_sum_val_c({snodes.data, snodes.count}, stypes, {&sst, 1}, 19, 1, txt, {}), {});
    if (mode == 3) active = EVE_test_sum_val_c({snodes.data, snodes.count}, stypes, {&sst, 1}, 21, 1,
                                               EVE_test_sum_val_c({snodes.data, snodes.count}, stypes, {&sst, 1}, 18, 1, txt, {}), {});
    if (mode == 4) active = EVE_test_sum_val_c({snodes.data, snodes.count}, stypes, {&sst, 1}, 22, 1,
                                               EVE_test_sum_val_c({snodes.data, snodes.count}, stypes, {&sst, 1}, 18, 1, txt, {}), {});
    assert(!sst.failed && EVE_test_valid_sum_c({snodes.data, snodes.count}, stypes, {&sst, 1}, active, {}));
    EVE_test_freeze_c(snodes, stypes, {&sst, 1}, 9, active, {});
    assert(!sst.failed);
    sa->slots_buf[(size_t)(sa->storages[(size_t)bsid].off + 1)].bits = 'X';
    sa->slots_buf[(size_t)(sa->storages[(size_t)bsid].off + 2)].bits = 'Y';
    EVE_test_drop_val_c({&sst, 1}, active);
    EVE_test_drop_val_c({&sst, 1}, bv);
    sa->sync_to_ct_memory(sum_file.ct_memory.get(), &sum_file);
    sa->sync_ast_after_eval(&sum_file);
    const Value *held = senv.frozen_e.ct;
    assert(senv.frozen_e.kind == ExprKind::ct_value && held);
    for (int depth = 0; depth < (mode < 2 ? 1 : 2); ++depth) {
      assert(held->sum_tag == 1 && held->agg && held->agg->size() == 1);
      held = &(*held->agg)[0];
    }
    assert(held->type == &T_STRING && !held->agg && held->string_owner);
    assert(str_eq(held->s, "BC") && sum_file.ct_memory->string_bytes == 3 && sst.string_work == 3);
  }

  for (int64_t tid : {18, 19}) {
    StringEnv uenv; File ufile; EvalArena *ua = uenv.setup(&ufile); EvalScratch usc;
    coax_t_EVE_State ust = usc.make_state(&ufile, ua, CB_default_steps(), CB_traversal_limit(), true, false);
    coax_t_EVM_Val empty = EVE_test_sum_val_c(file_ag_nodes(&ufile), file_ag_types(&ufile), {&ust, 1}, tid, 0, {}, {});
    EVE_test_freeze_c(file_ag_nodes_mut(&ufile), file_ag_types(&ufile), {&ust, 1}, 9, empty, {});
    ua->sync_to_ct_memory(ufile.ct_memory.get(), &ufile);
    ua->sync_ast_after_eval(&ufile);
    assert(!ust.failed && uenv.frozen_e.ct && uenv.frozen_e.ct->sum_tag == 0 && !uenv.frozen_e.ct->agg);
    assert(ufile.ct_memory->string_bytes == 0 && ust.string_work == 0);

    StringEnv ienv; File ifile; EvalArena *ia = ienv.setup(&ifile); EvalScratch isc;
    coax_t_EVE_State ist = isc.make_state(&ifile, ia, CB_default_steps(), CB_traversal_limit(), true, false);
    ist.current_loc = {7, 9, 31};
    coax_t_EVM_Val invalid{}; invalid.type = tid; invalid.sum_tag = 2;
    EVE_test_freeze_c(file_ag_nodes_mut(&ifile), file_ag_types(&ifile), {&ist, 1}, 11, invalid, ist.current_loc);
    ia->sync_to_ct_memory(ifile.ct_memory.get(), &ifile);
    ia->sync_ast_after_eval(&ifile);
    assert(ist.failed && isc.slice_str(ist.code_off, ist.code_len) == "E0401");
    assert(isc.slice_str(ist.msg_off, ist.msg_len).find("invalid active sum tag") != std::string::npos);
    assert(ist.fail_loc.line == 7 && ist.fail_loc.column == 9 && ist.fail_loc.offset == 31);
    assert(ienv.orig_e.kind == ExprKind::binary && ienv.orig_e.type == T_INT && ienv.orig_e.int_value == 73);
    assert(ienv.orig_e.lhs == &ienv.marker_e && !ienv.orig_e.ct && ifile.frozen_values.empty());
  }

  // Failed freeze & field_defaults under exhausted slots leave AST expressions untouched.
  {
    const int64_t asid = EVE_mem_new_storage_c({&arena->evm, 1}, st.storages, st.ht, {}, 0);
    assert(EVE_mem_resize_zero_c({&arena->evm, 1}, st.storages, st.slots_buf, st.ht, asid, 1, 11) == 0);
    coax_t_EVM_Val agg{}; agg.type = 23; agg.agg_id = asid;
    const int64_t fidx = arena->frozen_count++;
    arena->synced_frozen = arena->frozen_count;
    arena->frozen_ptrs.push_back(nullptr);
    arena->frozen_strs.push_back({});
    nodes.data[14].ct_id = (int32_t)fidx;
    arena->frozen_vals[(size_t)fidx] = share(st, agg);
    arena->sync_to_ct_memory(memory.get(), &file);
    const int64_t fsid = EVE_mem_new_storage_c({&arena->evm, 1}, st.storages, st.ht, {}, 0);
    assert(EVE_mem_reserve_c({&arena->evm, 1}, st.storages, st.slots_buf, st.ht, fsid, (int64_t)(CtMemory::max_slots() - memory->slots)) == 0);
    EVE_test_freeze_c(nodes, types, {&st, 1}, 11, agg, {});
    assert(st.failed && st.limit_kind == 4 && env.orig_e.kind == ExprKind::binary && env.orig_e.lhs == &env.marker_e);
    st.failed = false; st.limit_kind = 0; st.text_pos = 0;
    EVE_test_field_defaults_c(nodes, types, {&st, 1}, 12);
    arena->sync_ast_after_eval(&file);
    assert(st.failed && st.limit_kind == 4 && env.sdecl.defaults == 0 && env.init_e.kind == ExprKind::ct_value);
    EVE_mem_dec_storage_c({&arena->evm, 1}, st.storages, st.slots_buf, st.strs, fsid);
    EVE_mem_dec_storage_c({&arena->evm, 1}, st.storages, st.slots_buf, st.strs, asid);
  }
  EVE_test_drop_val_c({&st, 1}, borrowed);
  EVE_test_drop_val_c({&st, 1}, input);

  // Frozen string owners live during emission and release string_bytes on File teardown.
  std::shared_ptr<CtMemory> retained;
  {
    StringEnv ienv; File isolated; EvalArena *ia = ienv.setup(&isolated);
    retained = isolated.ct_memory;
    EvalScratch isc;
    coax_t_EVE_State ist = isc.make_state(&isolated, ia, CB_default_steps(), CB_traversal_limit(), true, false);
    const int64_t ssid = EVE_mem_new_str_c({&ia->evm, 1}, ist.strs, ist.str_bytes, 4);
    assert(ssid > 0);
    memcpy(ia->str_bytes.data() + ia->strs[(size_t)ssid].off, "abc", 4);
    coax_t_EVM_Val scalar{}; scalar.type = 3; scalar.str_id = ssid; scalar.count = 3;
    EVE_test_freeze_c(file_ag_nodes_mut(&isolated), file_ag_types(&isolated), {&ist, 1}, 9, scalar, {});
    EVE_test_drop_val_c({&ist, 1}, scalar);
    ia->sync_to_ct_memory(retained.get(), &isolated);
    ia->sync_ast_after_eval(&isolated);
    assert(retained->string_bytes == 4 && str_eq(ienv.frozen_e.text, "abc"));
  }
  assert(retained->string_bytes == 0);
  return 0;
}
