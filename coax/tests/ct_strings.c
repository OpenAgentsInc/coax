/* Exercise #authority compile-time string ownership and accounting under ASan/UBSan (R25, #34). */
#include "ct_eval_harness.h"

static void setup_string_graph(coax_t_AG_Type *tys, coax_t_AG_Node *nds) {
  cth_init_prim_types(tys);
  for (int i = 16; i < 25; i++) coax_default_t_AG_Type(&tys[i]);
  tys[16].kind = 11; tys[16].elem = 12;
  tys[17].kind = 10; tys[17].elem = 3;  tys[17].length = 1;
  tys[18].kind = 15; tys[18].elem = 3;
  tys[19].kind = 13; tys[19].decl = 2;
  tys[20].kind = 15; tys[20].elem = 19;
  tys[21].kind = 13; tys[21].decl = 5;
  tys[22].kind = 15; tys[22].elem = 18;
  tys[23].kind = 10; tys[23].elem = 11; tys[23].length = 1;
  tys[24].kind = 8;  tys[24].decl = 12;

  for (int i = 0; i < 20; i++) coax_default_t_AG_Node(&nds[i]);
  nds[2].kind = 77; nds[2].head = 3;
  nds[3].kind = 78; nds[3].type = 1;  nds[3].value = 0; nds[3].next = 4;
  nds[4].kind = 78; nds[4].type = 3;  nds[4].value = 1;
  nds[5].kind = 77; nds[5].head = 6;
  nds[6].kind = 78; nds[6].type = 1;  nds[6].value = 0; nds[6].next = 7;
  nds[7].kind = 78; nds[7].type = 18; nds[7].value = 1;
  nds[8].kind = 30; nds[8].type = 3;
  nds[9].kind = 24; nds[9].type = 3;
  nds[10].kind = 24; nds[10].type = 17;
  nds[11].kind = 23; nds[11].type = 11; nds[11].a = 1; nds[11].b = 1; nds[11].c = 1;
  nds[12].kind = 66; nds[12].type = 24; nds[12].head = 13;
  nds[13].kind = 69; nds[13].type = 23; nds[13].b = 14;
  nds[14].kind = 33; nds[14].type = 23; nds[14].ct_id = 0;
}

static coax_t_EVM_Val share_v(coax_t_EVE_State *st, coax_t_EVM_Val v) {
  if (v.agg_id > 0) EVE_mem_inc_storage_c(st->storages, v.agg_id);
  return v;
}

int main(void) {
  CtHarness h;
  cth_init(&h, 16384, (int64_t)CB_slot_limit() + 4096, 8192, (int64_t)CB_string_live_limit() + 65536);
  coax_t_AG_Type tys[25];
  coax_t_AG_Node nds[20];
  setup_string_graph(tys, nds);
  coax_v_t_AG_Node nodes_mut = {nds, 20};
  coax_rv_t_AG_Node nodes_ro = {nds, 20};
  coax_rv_t_AG_Type types_ro = {tys, 25};
  coax_t_AG_Loc zloc = {0, 0, 0};

  coax_t_EVE_State st = cth_state(&h, CB_default_steps(), CB_traversal_limit());
  int64_t in_sid = EVE_mem_new_storage_c((coax_v_t_EVM_Mem){&h.evm, 1}, st.storages, st.ht, zloc, 0);
  assert(in_sid > 0 && EVE_mem_resize_zero_c((coax_v_t_EVM_Mem){&h.evm, 1}, st.storages, st.slots_buf, st.ht, in_sid, 1024, 12) == 0);
  for (int64_t i = 0; i < 1024; i++) h.slots_buf[h.storages[in_sid].off + i].bits = (uint64_t)(i & 255);
  coax_t_EVM_Val input = {0}; input.type = 16; input.agg_id = in_sid; input.count = 1024;
  uint64_t start = h.evm.string_bytes;

  for (int i = 0; i < 5000; i++) {
    coax_t_EVM_Val s = EVE_test_do_cast_c(nodes_ro, types_ro, (coax_v_t_EVE_State){&st, 1}, 8, share_v(&st, input));
    assert(h.evm.string_bytes == start && st.string_work == 0 && s.agg_id == in_sid && s.count == 1024);
    assert(EVE_test_text_byte_c(nodes_ro, (coax_v_t_EVE_State){&st, 1}, s, 255) == 255);
    EVE_test_drop_val_c((coax_v_t_EVE_State){&st, 1}, s);
  }
  input.count = 0;
  {
    coax_t_EVM_Val empty = EVE_test_do_cast_c(nodes_ro, types_ro, (coax_v_t_EVE_State){&st, 1}, 8, share_v(&st, input));
    assert(empty.count == 0 && h.evm.string_bytes == start);
    EVE_test_drop_val_c((coax_v_t_EVE_State){&st, 1}, empty);
  }
  input.count = 1024;
  coax_t_EVM_Val first = EVE_test_do_cast_c(nodes_ro, types_ro, (coax_v_t_EVE_State){&st, 1}, 8, share_v(&st, input));
  coax_t_EVM_Val slice = share_v(&st, first); slice.offset += 1; slice.count -= 1;
  h.slots_buf[h.storages[in_sid].off + 1].bits = 42;
  assert(EVE_test_text_byte_c(nodes_ro, (coax_v_t_EVE_State){&st, 1}, first, 1) == 42);
  assert(EVE_test_text_byte_c(nodes_ro, (coax_v_t_EVE_State){&st, 1}, slice, 0) == 42);

  EVE_test_freeze_c(nodes_mut, types_ro, (coax_v_t_EVE_State){&st, 1}, 9, slice, zloc);
  h.slots_buf[h.storages[in_sid].off + 1].bits = 1;
  EVE_test_drop_val_c((coax_v_t_EVE_State){&st, 1}, first);
  EVE_test_drop_val_c((coax_v_t_EVE_State){&st, 1}, slice);
  assert(h.evm.string_bytes == start + 1024 && st.string_work == 1024);
  coax_t_EVM_Val fv9 = h.frozen_vals[nds[9].ct_id];
  assert(fv9.str_id > 0 && fv9.count == 1023 && h.str_bytes[h.strs[fv9.str_id].off] == 42);

  st.string_work = 0;
  coax_t_EVM_Val borrowed = EVE_test_do_cast_c(nodes_ro, types_ro, (coax_v_t_EVE_State){&st, 1}, 8, share_v(&st, input));
  while (CB_admit(st.string_work, 1025, CB_string_work_limit())) {
    coax_t_EVM_Val tmp = EVE_test_snapshot_c(nodes_ro, (coax_v_t_EVE_State){&st, 1}, borrowed);
    assert(!st.failed);
    EVE_test_drop_val_c((coax_v_t_EVE_State){&st, 1}, tmp);
  }
  uint64_t rem = CB_string_work_limit() - st.string_work;
  if (rem) {
    coax_t_EVM_Val part = borrowed; part.count = (int64_t)rem - 1;
    coax_t_EVM_Val tmp = EVE_test_snapshot_c(nodes_ro, (coax_v_t_EVE_State){&st, 1}, part);
    assert(!st.failed);
    EVE_test_drop_val_c((coax_v_t_EVE_State){&st, 1}, tmp);
  }
  assert(st.string_work == CB_string_work_limit());
  (void)EVE_test_snapshot_c(nodes_ro, (coax_v_t_EVE_State){&st, 1}, borrowed);
  assert(st.failed && st.limit_kind == 3 && h.evm.string_bytes == start + 1024);

  st.failed = 0; st.limit_kind = 0; st.string_work = 0; st.text_pos = 0;
  uint64_t live = h.evm.string_bytes;
  int64_t fill_str = EVE_mem_new_str_c((coax_v_t_EVM_Mem){&h.evm, 1}, st.strs, st.str_bytes, (int64_t)(CB_string_live_limit() - live));
  assert(fill_str > 0 && h.evm.string_bytes == CB_string_live_limit());
  (void)EVE_test_snapshot_c(nodes_ro, (coax_v_t_EVE_State){&st, 1}, borrowed);
  assert(st.failed && st.limit_kind == 3 && h.evm.string_bytes == CB_string_live_limit());
  EVE_mem_dec_str_c((coax_v_t_EVM_Mem){&h.evm, 1}, st.strs, fill_str);
  assert(h.evm.string_bytes == live);
  st.failed = 0; st.limit_kind = 0; st.text_pos = 0;

  {
    int64_t box_sid = EVE_mem_new_storage_c((coax_v_t_EVM_Mem){&h.evm, 1}, st.storages, st.ht, zloc, 0);
    coax_t_EVM_Val b3 = EVE_test_do_cast_c(nodes_ro, types_ro, (coax_v_t_EVE_State){&st, 1}, 8, share_v(&st, input));
    b3.count = 3;
    assert(EVE_mem_push_c((coax_v_t_EVM_Mem){&h.evm, 1}, st.storages, st.slots_buf, st.strs, st.ht, box_sid, b3) == 0);
    EVE_test_drop_val_c((coax_v_t_EVE_State){&st, 1}, b3);
    coax_t_EVM_Val boxed = {0}; boxed.type = 17; boxed.agg_id = box_sid;
    EVE_test_freeze_c(nodes_mut, types_ro, (coax_v_t_EVE_State){&st, 1}, 10, boxed, zloc);
    EVE_test_drop_val_c((coax_v_t_EVE_State){&st, 1}, boxed);
    h.slots_buf[h.storages[in_sid].off].bits = 'z';
    coax_t_EVM_Val elem = h.slots_buf[h.storages[h.frozen_vals[nds[10].ct_id].agg_id].off];
    assert(elem.agg_id == 0 && elem.str_id > 0 && memcmp(h.str_bytes + h.strs[elem.str_id].off, "\0\1\2", 3) == 0);
  }

  for (int mode = 0; mode < 5; mode++) {
    CtHarness sh; cth_init(&sh, 256, 1024, 256, 4096);
    coax_t_AG_Type stys[25]; coax_t_AG_Node snds[20]; setup_string_graph(stys, snds);
    coax_t_EVE_State sst = cth_state(&sh, CB_default_steps(), CB_traversal_limit());
    int64_t bsid = EVE_mem_new_storage_c((coax_v_t_EVM_Mem){&sh.evm, 1}, sst.storages, sst.ht, zloc, 0);
    for (uint8_t ch = 'A'; ch <= 'D'; ch++) {
      coax_t_EVM_Val cv = {0}; cv.type = 12; cv.bits = ch;
      assert(EVE_mem_push_c((coax_v_t_EVM_Mem){&sh.evm, 1}, sst.storages, sst.slots_buf, sst.strs, sst.ht, bsid, cv) == 0);
    }
    coax_t_EVM_Val bv = {0}; bv.type = 16; bv.agg_id = bsid; bv.count = 4;
    coax_t_EVM_Val txt = EVE_test_do_cast_c((coax_rv_t_AG_Node){snds, 20}, (coax_rv_t_AG_Type){stys, 25}, (coax_v_t_EVE_State){&sst, 1}, 8, share_v(&sst, bv));
    txt.offset = 1; txt.count = 2;
    coax_t_EVM_Val active = {0};
    if (mode < 2) active = EVE_test_sum_val_c((coax_rv_t_AG_Node){snds, 20}, (coax_rv_t_AG_Type){stys, 25}, (coax_v_t_EVE_State){&sst, 1}, 18 + mode, 1, txt, zloc);
    else {
      int64_t inner_t = (mode == 2) ? 19 : 18;
      coax_t_EVM_Val inner = EVE_test_sum_val_c((coax_rv_t_AG_Node){snds, 20}, (coax_rv_t_AG_Type){stys, 25}, (coax_v_t_EVE_State){&sst, 1}, inner_t, 1, txt, zloc);
      active = EVE_test_sum_val_c((coax_rv_t_AG_Node){snds, 20}, (coax_rv_t_AG_Type){stys, 25}, (coax_v_t_EVE_State){&sst, 1}, 18 + mode, 1, inner, zloc);
    }
    assert(!sst.failed && EVE_test_valid_sum_c((coax_rv_t_AG_Node){snds, 20}, (coax_rv_t_AG_Type){stys, 25}, (coax_v_t_EVE_State){&sst, 1}, active, zloc));
    EVE_test_freeze_c((coax_v_t_AG_Node){snds, 20}, (coax_rv_t_AG_Type){stys, 25}, (coax_v_t_EVE_State){&sst, 1}, 9, active, zloc);
    sh.slots_buf[sh.storages[bsid].off + 1].bits = 'X';
    sh.slots_buf[sh.storages[bsid].off + 2].bits = 'Y';
    EVE_test_drop_val_c((coax_v_t_EVE_State){&sst, 1}, active);
    EVE_test_drop_val_c((coax_v_t_EVE_State){&sst, 1}, bv);
    coax_t_EVM_Val held = sh.frozen_vals[snds[9].ct_id];
    for (int d = 0; d < (mode < 2 ? 1 : 2); d++) { assert(held.sum_tag == 1 && held.agg_id > 0); held = sh.slots_buf[sh.storages[held.agg_id].off]; }
    assert(held.type == 3 && held.str_id > 0 && memcmp(sh.str_bytes + sh.strs[held.str_id].off, "BC", 2) == 0);
    assert(sh.evm.string_bytes == 3 && sst.string_work == 3);
    cth_free(&sh);
  }

  for (int k = 0; k < 2; k++) {
    int64_t tid = 18 + k;
    CtHarness uh; cth_init(&uh, 256, 1024, 256, 4096);
    coax_t_AG_Type utys[25]; coax_t_AG_Node unds[20]; setup_string_graph(utys, unds);
    coax_t_EVE_State ust = cth_state(&uh, CB_default_steps(), CB_traversal_limit());
    coax_t_EVM_Val zval = {0};
    coax_t_EVM_Val empty = EVE_test_sum_val_c((coax_rv_t_AG_Node){unds, 20}, (coax_rv_t_AG_Type){utys, 25}, (coax_v_t_EVE_State){&ust, 1}, tid, 0, zval, zval.agg_id ? zloc : zloc);
    EVE_test_freeze_c((coax_v_t_AG_Node){unds, 20}, (coax_rv_t_AG_Type){utys, 25}, (coax_v_t_EVE_State){&ust, 1}, 9, empty, zloc);
    assert(!ust.failed && uh.frozen_vals[unds[9].ct_id].sum_tag == 0 && uh.evm.string_bytes == 0);
    ust.current_loc = (coax_t_AG_Loc){7, 9, 31};
    coax_t_EVM_Val invalid = {0}; invalid.type = tid; invalid.sum_tag = 2;
    EVE_test_freeze_c((coax_v_t_AG_Node){unds, 20}, (coax_rv_t_AG_Type){utys, 25}, (coax_v_t_EVE_State){&ust, 1}, 11, invalid, ust.current_loc);
    assert(ust.failed && ust.code_len == 5 && memcmp(uh.text_buf + ust.code_off, "E0401", 5) == 0);
    assert(ust.fail_loc.line == 7 && ust.fail_loc.column == 9 && unds[11].kind == 23 && unds[11].ct_id == -1);
    cth_free(&uh);
  }

  {
    int64_t asid = EVE_mem_new_storage_c((coax_v_t_EVM_Mem){&h.evm, 1}, st.storages, st.ht, zloc, 0);
    assert(EVE_mem_resize_zero_c((coax_v_t_EVM_Mem){&h.evm, 1}, st.storages, st.slots_buf, st.ht, asid, 1, 11) == 0);
    coax_t_EVM_Val agg = {0}; agg.type = 23; agg.agg_id = asid;
    int64_t fidx = h.frozen_count++;
    nds[14].ct_id = (int32_t)fidx;
    h.frozen_vals[fidx] = share_v(&st, agg);
    int64_t fsid = EVE_mem_new_storage_c((coax_v_t_EVM_Mem){&h.evm, 1}, st.storages, st.ht, zloc, 0);
    assert(EVE_mem_reserve_c((coax_v_t_EVM_Mem){&h.evm, 1}, st.storages, st.slots_buf, st.ht, fsid, (int64_t)(CB_slot_limit() - h.evm.slots)) == 0);
    EVE_test_freeze_c(nodes_mut, types_ro, (coax_v_t_EVE_State){&st, 1}, 11, agg, zloc);
    assert(st.failed && st.limit_kind == 4 && nds[11].kind == 23 && nds[11].ct_id == -1);
    st.failed = 0; st.limit_kind = 0; st.text_pos = 0;
    EVE_test_field_defaults_c(nodes_mut, types_ro, (coax_v_t_EVE_State){&st, 1}, 12);
    assert(st.failed && st.limit_kind == 4 && h.struct_defs[12] == 0);
    EVE_mem_dec_storage_c((coax_v_t_EVM_Mem){&h.evm, 1}, st.storages, st.slots_buf, st.strs, fsid);
    EVE_mem_dec_storage_c((coax_v_t_EVM_Mem){&h.evm, 1}, st.storages, st.slots_buf, st.strs, asid);
  }
  EVE_test_drop_val_c((coax_v_t_EVE_State){&st, 1}, borrowed);
  EVE_test_drop_val_c((coax_v_t_EVE_State){&st, 1}, input);
  cth_free(&h);
  assert(h.evm.string_bytes == 0);
  return 0;
}
