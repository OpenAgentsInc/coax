/* Observe #authority evaluator aggregate traversal admission under ASan/UBSan (R25, #34). */
#include "ct_eval_harness.h"

int main(void) {
  CtHarness h;
  cth_init(&h, 4096, 65536, 256, 4096);
  coax_t_AG_Type tys[19];
  cth_init_prim_types(tys);
  for (int i = 16; i < 19; i++) coax_default_t_AG_Type(&tys[i]);
  tys[16].kind = 10; tys[16].elem = 12; tys[16].length = 3;
  tys[17].kind = 8;  tys[17].decl = 2;
  tys[18].kind = 8;  tys[18].decl = 5;

  coax_t_AG_Node nds[24];
  for (int i = 0; i < 24; i++) coax_default_t_AG_Node(&nds[i]);
  nds[2].kind = 66; nds[2].type = 17; nds[2].head = 3;
  nds[3].kind = 69; nds[3].type = 12; nds[3].next = 4;
  nds[4].kind = 69; nds[4].type = 12;
  nds[5].kind = 66; nds[5].type = 18; nds[5].head = 6;
  nds[6].kind = 69; nds[6].type = 12; nds[6].b = 8; nds[6].next = 7;
  nds[7].kind = 69; nds[7].type = 12; nds[7].b = 9;
  nds[8].kind = 16; nds[8].type = 12; nds[8].value = 5;
  nds[9].kind = 16; nds[9].type = 12; nds[9].value = 5;
  nds[10].kind = 23; nds[10].type = 11; nds[10].a = 8; nds[10].b = 9;
  nds[11].kind = 16; nds[11].type = 12; nds[11].value = 7;
  nds[12].kind = 71; nds[12].field_index = 0; nds[12].a = 11; nds[12].next = 13;
  nds[13].kind = 71; nds[13].field_index = 1; nds[13].a = 11;
  nds[14].kind = 28; nds[14].type = 17; nds[14].head = 12;
  nds[15].kind = 16; nds[15].type = 12; nds[15].value = 9; nds[15].next = 16;
  nds[16].kind = 16; nds[16].type = 12; nds[16].value = 9; nds[16].next = 17;
  nds[17].kind = 16; nds[17].type = 12; nds[17].value = 9;
  nds[18].kind = 29; nds[18].type = 16; nds[18].head = 15;

  coax_v_t_AG_Node nodes_mut = {nds, 24};
  coax_rv_t_AG_Node nodes_ro = {nds, 24};
  coax_rv_t_AG_Type types_ro = {tys, 19};
  coax_t_AG_Loc zloc = {0, 0, 0};

  int64_t in_sid = EVE_mem_new_storage_c((coax_v_t_EVM_Mem){&h.evm, 1}, (coax_v_t_EVM_Storage){h.storages, h.storage_cap}, (coax_v_t_EVM_Holder){h.ht, h.ht_cap}, zloc, 0);
  assert(EVE_mem_resize_zero_c((coax_v_t_EVM_Mem){&h.evm, 1}, (coax_v_t_EVM_Storage){h.storages, h.storage_cap}, (coax_v_t_EVM_Val){h.slots_buf, h.slot_cap}, (coax_v_t_EVM_Holder){h.ht, h.ht_cap}, in_sid, 3, 12) == 0);
  for (int64_t i = 0; i < 3; i++) h.slots_buf[h.storages[in_sid].off + i].bits = 7;
  coax_t_EVM_Val input = {0}; input.type = 16; input.agg_id = in_sid;
  uint64_t baseline_slots = h.evm.slots;

  {
    coax_t_EVE_State st = cth_state(&h, CB_default_steps(), 0);
    coax_t_EVM_Val a = {0}, b = {0}; a.type = 12; a.bits = 7; b.type = 12;
    coax_t_EVM_Val copied = EVE_test_clone_c(nodes_ro, types_ro, (coax_v_t_EVE_State){&st, 1}, a);
    EVE_test_assign_c(nodes_ro, types_ro, (coax_v_t_EVE_State){&st, 1}, (coax_v_t_EVM_Val){&b, 1}, copied);
    assert(!EVE_test_contains_view_c(nodes_ro, types_ro, (coax_v_t_EVE_State){&st, 1}, a));
    assert(!st.failed && b.bits == 7 && st.traversal_work == 0);
  }
  {
    coax_t_EVE_State st = cth_state(&h, CB_default_steps(), 4);
    coax_t_EVM_Val copied = EVE_test_clone_c(nodes_ro, types_ro, (coax_v_t_EVE_State){&st, 1}, input);
    assert(!st.failed && st.traversal_work == 4 && copied.agg_id != input.agg_id);
    EVE_test_drop_val_c((coax_v_t_EVE_State){&st, 1}, copied);
  }
  assert(h.evm.slots == baseline_slots);
  {
    coax_t_EVE_State st = cth_state(&h, CB_default_steps(), 3);
    coax_t_EVM_Val copied = EVE_test_clone_c(nodes_ro, types_ro, (coax_v_t_EVE_State){&st, 1}, input);
    assert(st.failed && st.trav_exceeded && st.traversal_work == 3 && copied.agg_id == 0);
  }
  assert(h.evm.slots == baseline_slots);
  {
    coax_t_EVE_State st = cth_state(&h, CB_default_steps(), 4);
    assert(!EVE_test_contains_view_c(nodes_ro, types_ro, (coax_v_t_EVE_State){&st, 1}, input) && !st.failed && st.traversal_work == 4);
  }
  {
    coax_t_EVE_State st = cth_state(&h, CB_default_steps(), 3);
    EVE_test_freeze_c(nodes_mut, types_ro, (coax_v_t_EVE_State){&st, 1}, 10, input, zloc);
    assert(st.failed && st.trav_exceeded && nds[10].kind == 23 && nds[10].ct_id == -1);
  }
  {
    int64_t out_sid = EVE_mem_new_storage_c((coax_v_t_EVM_Mem){&h.evm, 1}, (coax_v_t_EVM_Storage){h.storages, h.storage_cap}, (coax_v_t_EVM_Holder){h.ht, h.ht_cap}, zloc, 0);
    assert(EVE_mem_resize_zero_c((coax_v_t_EVM_Mem){&h.evm, 1}, (coax_v_t_EVM_Storage){h.storages, h.storage_cap}, (coax_v_t_EVM_Val){h.slots_buf, h.slot_cap}, (coax_v_t_EVM_Holder){h.ht, h.ht_cap}, out_sid, 3, 12) == 0);
    coax_t_EVM_Val output = {0}; output.type = 16; output.agg_id = out_sid;
    coax_t_EVE_State st1 = cth_state(&h, CB_default_steps(), 4);
    EVE_test_assign_c(nodes_ro, types_ro, (coax_v_t_EVE_State){&st1, 1}, (coax_v_t_EVM_Val){&output, 1}, input);
    assert(!st1.failed && st1.traversal_work == 4 && h.slots_buf[h.storages[out_sid].off + 2].bits == 7);
    coax_t_EVE_State st2 = cth_state(&h, CB_default_steps(), 3);
    EVE_test_assign_c(nodes_ro, types_ro, (coax_v_t_EVE_State){&st2, 1}, (coax_v_t_EVM_Val){&output, 1}, input);
    assert(st2.failed && st2.trav_exceeded && st2.traversal_work == 3);
    EVE_mem_dec_storage_c((coax_v_t_EVM_Mem){&h.evm, 1}, (coax_v_t_EVM_Storage){h.storages, h.storage_cap}, (coax_v_t_EVM_Val){h.slots_buf, h.slot_cap}, (coax_v_t_EVM_Str){h.strs, h.str_cap}, out_sid);
  }
  {
    coax_t_EVE_State s1 = cth_state(&h, CB_default_steps(), 1);
    (void)EVE_test_zero_c(nodes_mut, types_ro, (coax_v_t_EVE_State){&s1, 1}, 17, zloc);
    assert(s1.failed && s1.trav_exceeded);
    coax_t_EVE_State s2 = cth_state(&h, CB_default_steps(), 2);
    coax_t_EVM_Val res = EVE_test_zero_c(nodes_mut, types_ro, (coax_v_t_EVE_State){&s2, 1}, 17, zloc);
    assert(!s2.failed && s2.traversal_work == 2 && h.storages[res.agg_id].len == 2);
    EVE_test_drop_val_c((coax_v_t_EVE_State){&s2, 1}, res);
  }
  {
    coax_t_EVE_State s1 = cth_state(&h, CB_default_steps(), 1);
    (void)EVE_test_zero_c(nodes_mut, types_ro, (coax_v_t_EVE_State){&s1, 1}, 18, zloc);
    assert(s1.failed && s1.trav_exceeded && h.struct_defs[5] == 0);
    coax_t_EVE_State s2 = cth_state(&h, CB_default_steps(), 4);
    coax_t_EVM_Val res = EVE_test_zero_c(nodes_mut, types_ro, (coax_v_t_EVE_State){&s2, 1}, 18, zloc);
    assert(!s2.failed && s2.traversal_work == 4 && h.slots_buf[h.storages[res.agg_id].off].bits == 5 && h.struct_defs[5] == 2);
    EVE_test_drop_val_c((coax_v_t_EVE_State){&s2, 1}, res);
  }
  {
    coax_t_EVE_State s1 = cth_state(&h, CB_default_steps(), 3);
    (void)EVE_test_expr_c(nodes_mut, types_ro, (coax_v_t_EVE_State){&s1, 1}, 14, 1);
    assert(s1.failed && s1.trav_exceeded);
    coax_t_EVE_State s2 = cth_state(&h, CB_default_steps(), 4);
    coax_t_EVM_Val res = EVE_test_expr_c(nodes_mut, types_ro, (coax_v_t_EVE_State){&s2, 1}, 14, 1);
    assert(!s2.failed && s2.traversal_work == 4 && h.slots_buf[h.storages[res.agg_id].off + 1].bits == 7);
    EVE_test_drop_val_c((coax_v_t_EVE_State){&s2, 1}, res);
  }
  {
    coax_t_EVE_State s1 = cth_state(&h, CB_default_steps(), 2);
    (void)EVE_test_expr_c(nodes_mut, types_ro, (coax_v_t_EVE_State){&s1, 1}, 18, 1);
    assert(s1.failed && s1.trav_exceeded);
    coax_t_EVE_State s2 = cth_state(&h, CB_default_steps(), 3);
    coax_t_EVM_Val res = EVE_test_expr_c(nodes_mut, types_ro, (coax_v_t_EVE_State){&s2, 1}, 18, 1);
    assert(!s2.failed && s2.traversal_work == 3 && h.slots_buf[h.storages[res.agg_id].off + 2].bits == 9);
    EVE_test_drop_val_c((coax_v_t_EVE_State){&s2, 1}, res);
  }
  EVE_mem_dec_storage_c((coax_v_t_EVM_Mem){&h.evm, 1}, (coax_v_t_EVM_Storage){h.storages, h.storage_cap}, (coax_v_t_EVM_Val){h.slots_buf, h.slot_cap}, (coax_v_t_EVM_Str){h.strs, h.str_cap}, in_sid);
  cth_free(&h);
  return 0;
}
