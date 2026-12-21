// Observe #authority evaluator aggregate traversal admission under ASan/UBSan (R25, #34).
#define main coax_driver_main
#include "../src/main.cpp"
#undef main
#include <cassert>

namespace {
using namespace coax;

struct TraversalEnv {
  TypeInfo arr3_u8, st_no_def, st_with_def;
  Field f_no[2], f_def[2];
  Expr def_e[2], orig_e;
  StructDecl decl_no, decl_def;
  StructDecl *sds[2]{};

  EvalArena *setup(File *file) {
    auto inp = std::make_shared<CheckInput>();
    arr3_u8.ck_id = 16; arr3_u8.kind = TypeKind::array; arr3_u8.elem = &T_U8; arr3_u8.length = 3; arr3_u8.name = "[3]u8";
    f_no[0].type = &T_U8; f_no[1].type = &T_U8;
    decl_no.ck_id = 2; decl_no.name = {"NoDef", 5}; decl_no.fields = {f_no, 2};
    st_no_def.ck_id = 17; st_no_def.kind = TypeKind::struct_; st_no_def.name = "NoDef"; st_no_def.struct_decl = &decl_no; decl_no.type = &st_no_def;

    for (int i = 0; i < 2; i++) {
      def_e[i].ck_id = 8 + i; def_e[i].kind = ExprKind::int_lit; def_e[i].type = &T_U8; def_e[i].int_value = 5;
      f_def[i].type = &T_U8; f_def[i].init = &def_e[i];
    }
    decl_def.ck_id = 5; decl_def.name = {"WithDef", 7}; decl_def.fields = {f_def, 2};
    st_with_def.ck_id = 18; st_with_def.kind = TypeKind::struct_; st_with_def.name = "WithDef"; st_with_def.struct_decl = &decl_def; decl_def.type = &st_with_def;

    std::vector<Type> tys = {
        &T_INVALID, &T_VOID, &T_BOOL, &T_STRING, &T_UNTYPED_INT, &T_UNTYPED_FLOAT,
        &T_F32, &T_F64, &T_S8, &T_S16, &T_S32, &T_S64, &T_U8, &T_U16, &T_U32, &T_U64,
        &arr3_u8, &st_no_def, &st_with_def};
    inp->type_objects = tys;
    inp->ag_types.resize(tys.size());
    for (size_t i = 0; i < tys.size(); i++) {
      auto &at = inp->ag_types[i];
      at.kind = (uint8_t)tys[i]->kind;
      at.bits = tys[i]->bits;
      at.is_signed = tys[i]->is_signed;
      at.elem = tys[i]->elem ? tys[i]->elem->ck_id : 0;
      at.length = tys[i]->length;
      if (i == 17) at.decl = 2;
      if (i == 18) at.decl = 5;
      at.name = {tys[i]->name.data(), (int64_t)tys[i]->name.size()};
    }

    inp->objects.resize(24, nullptr);
    inp->ag_nodes.resize(24);
    for (auto &an : inp->ag_nodes) { an.ct_id = -1; an.old_index = -1; }
    // 2: struct NoDef (fields 3, 4)
    inp->objects[2] = &decl_no;
    inp->ag_nodes[2].kind = 66; inp->ag_nodes[2].type = 17; inp->ag_nodes[2].head = 3;
    inp->ag_nodes[3].kind = 69; inp->ag_nodes[3].type = 12; inp->ag_nodes[3].next = 4;
    inp->ag_nodes[4].kind = 69; inp->ag_nodes[4].type = 12;
    // 5: struct WithDef (fields 6, 7 with init 8, 9 = 5u8)
    inp->objects[5] = &decl_def;
    inp->ag_nodes[5].kind = 66; inp->ag_nodes[5].type = 18; inp->ag_nodes[5].head = 6;
    inp->ag_nodes[6].kind = 69; inp->ag_nodes[6].type = 12; inp->ag_nodes[6].b = 8; inp->ag_nodes[6].next = 7;
    inp->ag_nodes[7].kind = 69; inp->ag_nodes[7].type = 12; inp->ag_nodes[7].b = 9;
    inp->objects[8] = &def_e[0]; inp->ag_nodes[8].kind = 16; inp->ag_nodes[8].type = 12; inp->ag_nodes[8].value = 5;
    inp->objects[9] = &def_e[1]; inp->ag_nodes[9].kind = 16; inp->ag_nodes[9].type = 12; inp->ag_nodes[9].value = 5;
    // 10: orig_e (binary)
    orig_e.ck_id = 10; orig_e.kind = ExprKind::binary; orig_e.type = T_INT; inp->objects[10] = &orig_e;
    inp->ag_nodes[10].kind = 23; inp->ag_nodes[10].type = 11; inp->ag_nodes[10].a = 8; inp->ag_nodes[10].b = 9;
    // 11..14: struct_lit NoDef.{f0=7, f1=7}
    inp->ag_nodes[11].kind = 16; inp->ag_nodes[11].type = 12; inp->ag_nodes[11].value = 7;
    inp->ag_nodes[12].kind = 71; inp->ag_nodes[12].field_index = 0; inp->ag_nodes[12].a = 11; inp->ag_nodes[12].next = 13;
    inp->ag_nodes[13].kind = 71; inp->ag_nodes[13].field_index = 1; inp->ag_nodes[13].a = 11;
    inp->ag_nodes[14].kind = 28; inp->ag_nodes[14].type = 17; inp->ag_nodes[14].head = 12;
    // 15..18: array_lit [3]u8.[9, 9, 9]
    inp->ag_nodes[15].kind = 16; inp->ag_nodes[15].type = 12; inp->ag_nodes[15].value = 9; inp->ag_nodes[15].next = 16;
    inp->ag_nodes[16].kind = 16; inp->ag_nodes[16].type = 12; inp->ag_nodes[16].value = 9; inp->ag_nodes[16].next = 17;
    inp->ag_nodes[17].kind = 16; inp->ag_nodes[17].type = 12; inp->ag_nodes[17].value = 9;
    inp->ag_nodes[18].kind = 29; inp->ag_nodes[18].type = 16; inp->ag_nodes[18].head = 15;

    sds[0] = &decl_no;
    sds[1] = &decl_def;
    file->structs = {sds, 2};
    file->check_input = std::move(inp);
    ag_push_file(file);
    return ensure_eval_arena(file);
  }
};
}  // namespace

int main() {
  using namespace coax;
  TraversalEnv env;
  File file;
  EvalArena *arena = env.setup(&file);
  EvalScratch sc;
  auto nodes = file_ag_nodes_mut(&file);
  auto types = file_ag_types(&file);

  const int64_t in_sid = EVE_mem_new_storage_c({&arena->evm, 1}, {arena->storages.data(), (int64_t)arena->storages.size()},
                                               {arena->ht.data(), (int64_t)arena->ht.size()}, {}, 0);
  assert(EVE_mem_resize_zero_c({&arena->evm, 1}, {arena->storages.data(), (int64_t)arena->storages.size()},
                               {arena->slots_buf.data(), (int64_t)arena->slots_buf.size()},
                               {arena->ht.data(), (int64_t)arena->ht.size()}, in_sid, 3, 12) == 0);
  for (int64_t i = 0; i < 3; i++) arena->slots_buf[(size_t)(arena->storages[(size_t)in_sid].off + i)].bits = 7;
  arena->sync_to_ct_memory(file.ct_memory.get(), &file);
  coax_t_EVM_Val input{}; input.type = 16; input.agg_id = in_sid;
  const auto baseline_slots = file.ct_memory->slots;

  {
    coax_t_EVE_State st = sc.make_state(&file, arena, CB_default_steps(), 0, true, false);
    coax_t_EVM_Val a{}; a.type = 12; a.bits = 7;
    coax_t_EVM_Val b{}; b.type = 12; b.bits = 0;
    coax_t_EVM_Val copied = EVE_test_clone_c({nodes.data, nodes.count}, types, {&st, 1}, a);
    EVE_test_assign_c({nodes.data, nodes.count}, types, {&st, 1}, {&b, 1}, copied);
    assert(!EVE_test_contains_view_c({nodes.data, nodes.count}, types, {&st, 1}, a));
    assert(!st.failed && b.bits == 7 && st.traversal_work == 0);
  }
  {
    coax_t_EVE_State st = sc.make_state(&file, arena, CB_default_steps(), 4, true, false);
    coax_t_EVM_Val copied = EVE_test_clone_c({nodes.data, nodes.count}, types, {&st, 1}, input);
    assert(!st.failed && st.traversal_work == 4 && copied.agg_id != input.agg_id);
    EVE_test_drop_val_c({&st, 1}, copied);
    arena->sync_to_ct_memory(file.ct_memory.get(), &file);
  }
  assert(file.ct_memory->slots == baseline_slots);
  {
    coax_t_EVE_State st = sc.make_state(&file, arena, CB_default_steps(), 3, true, false);
    coax_t_EVM_Val copied = EVE_test_clone_c({nodes.data, nodes.count}, types, {&st, 1}, input);
    arena->sync_to_ct_memory(file.ct_memory.get(), &file);
    assert(st.failed && st.trav_exceeded && st.traversal_work == 3 && copied.agg_id == 0);
  }
  assert(file.ct_memory->slots == baseline_slots);
  {
    coax_t_EVE_State st = sc.make_state(&file, arena, CB_default_steps(), 4, true, false);
    assert(!EVE_test_contains_view_c({nodes.data, nodes.count}, types, {&st, 1}, input) && !st.failed && st.traversal_work == 4);
  }
  {
    coax_t_EVE_State st = sc.make_state(&file, arena, CB_default_steps(), 3, true, false);
    EVE_test_freeze_c(nodes, types, {&st, 1}, 10, input, {});
    arena->sync_ast_after_eval(&file);
    assert(st.failed && st.trav_exceeded && env.orig_e.kind == ExprKind::binary && env.orig_e.type == T_INT);
  }
  {
    const int64_t out_sid = EVE_mem_new_storage_c({&arena->evm, 1}, {arena->storages.data(), (int64_t)arena->storages.size()},
                                                  {arena->ht.data(), (int64_t)arena->ht.size()}, {}, 0);
    assert(EVE_mem_resize_zero_c({&arena->evm, 1}, {arena->storages.data(), (int64_t)arena->storages.size()},
                                 {arena->slots_buf.data(), (int64_t)arena->slots_buf.size()},
                                 {arena->ht.data(), (int64_t)arena->ht.size()}, out_sid, 3, 12) == 0);
    coax_t_EVM_Val output{}; output.type = 16; output.agg_id = out_sid;
    {
      coax_t_EVE_State st = sc.make_state(&file, arena, CB_default_steps(), 4, true, false);
      EVE_test_assign_c({nodes.data, nodes.count}, types, {&st, 1}, {&output, 1}, input);
      assert(!st.failed && st.traversal_work == 4 && arena->slots_buf[(size_t)(arena->storages[(size_t)out_sid].off + 2)].bits == 7);
    }
    {
      coax_t_EVE_State st = sc.make_state(&file, arena, CB_default_steps(), 3, true, false);
      EVE_test_assign_c({nodes.data, nodes.count}, types, {&st, 1}, {&output, 1}, input);
      assert(st.failed && st.trav_exceeded && st.traversal_work == 3);
    }
    EVE_mem_dec_storage_c({&arena->evm, 1}, {arena->storages.data(), (int64_t)arena->storages.size()},
                          {arena->slots_buf.data(), (int64_t)arena->slots_buf.size()},
                          {arena->strs.data(), (int64_t)arena->strs.size()}, out_sid);
  }
  {
    coax_t_EVE_State short_st = sc.make_state(&file, arena, CB_default_steps(), 1, true, false);
    (void)EVE_test_zero_c(nodes, types, {&short_st, 1}, 17, {});
    assert(short_st.failed && short_st.trav_exceeded);
    coax_t_EVE_State exact_st = sc.make_state(&file, arena, CB_default_steps(), 2, true, false);
    coax_t_EVM_Val res = EVE_test_zero_c(nodes, types, {&exact_st, 1}, 17, {});
    assert(!exact_st.failed && exact_st.traversal_work == 2 && arena->storages[(size_t)res.agg_id].len == 2);
    EVE_test_drop_val_c({&exact_st, 1}, res);
  }
  {
    coax_t_EVE_State short_st = sc.make_state(&file, arena, CB_default_steps(), 1, true, false);
    (void)EVE_test_zero_c(nodes, types, {&short_st, 1}, 18, {});
    arena->sync_ast_after_eval(&file);
    assert(short_st.failed && short_st.trav_exceeded && env.decl_def.defaults == 0);
    coax_t_EVE_State exact_st = sc.make_state(&file, arena, CB_default_steps(), 4, true, false);
    coax_t_EVM_Val res = EVE_test_zero_c(nodes, types, {&exact_st, 1}, 18, {});
    arena->sync_ast_after_eval(&file);
    assert(!exact_st.failed && exact_st.traversal_work == 4 &&
           arena->slots_buf[(size_t)arena->storages[(size_t)res.agg_id].off].bits == 5 && env.decl_def.defaults == 2);
    EVE_test_drop_val_c({&exact_st, 1}, res);
  }
  {
    coax_t_EVE_State short_st = sc.make_state(&file, arena, CB_default_steps(), 3, true, false);
    (void)EVE_test_expr_c(nodes, types, {&short_st, 1}, 14, true);
    assert(short_st.failed && short_st.trav_exceeded);
    coax_t_EVE_State exact_st = sc.make_state(&file, arena, CB_default_steps(), 4, true, false);
    coax_t_EVM_Val res = EVE_test_expr_c(nodes, types, {&exact_st, 1}, 14, true);
    assert(!exact_st.failed && exact_st.traversal_work == 4 &&
           arena->slots_buf[(size_t)(arena->storages[(size_t)res.agg_id].off + 1)].bits == 7);
    EVE_test_drop_val_c({&exact_st, 1}, res);
  }
  {
    coax_t_EVE_State short_st = sc.make_state(&file, arena, CB_default_steps(), 2, true, false);
    (void)EVE_test_expr_c(nodes, types, {&short_st, 1}, 18, true);
    assert(short_st.failed && short_st.trav_exceeded);
    coax_t_EVE_State exact_st = sc.make_state(&file, arena, CB_default_steps(), 3, true, false);
    coax_t_EVM_Val res = EVE_test_expr_c(nodes, types, {&exact_st, 1}, 18, true);
    assert(!exact_st.failed && exact_st.traversal_work == 3 &&
           arena->slots_buf[(size_t)(arena->storages[(size_t)res.agg_id].off + 2)].bits == 9);
    EVE_test_drop_val_c({&exact_st, 1}, res);
  }
  EVE_mem_dec_storage_c({&arena->evm, 1}, {arena->storages.data(), (int64_t)arena->storages.size()},
                        {arena->slots_buf.data(), (int64_t)arena->slots_buf.size()},
                        {arena->strs.data(), (int64_t)arena->strs.size()}, in_sid);
  return 0;
}
