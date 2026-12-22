/* Exercise the #authority Coax evaluator's aggregate owner and allocator under ASan/UBSan (R25, #34). */
#include "ct_eval_harness.h"

static int64_t new_stor(CtHarness *h, coax_t_AG_Loc loc) {
  return EVE_mem_new_storage_c((coax_v_t_EVM_Mem){&h->evm, 1}, (coax_v_t_EVM_Storage){h->storages, h->storage_cap},
                               (coax_v_t_EVM_Holder){h->ht, h->ht_cap}, loc, 0);
}
static int64_t res_stor(CtHarness *h, int64_t sid, int64_t n) {
  return EVE_mem_reserve_c((coax_v_t_EVM_Mem){&h->evm, 1}, (coax_v_t_EVM_Storage){h->storages, h->storage_cap},
                           (coax_v_t_EVM_Val){h->slots_buf, h->slot_cap}, (coax_v_t_EVM_Holder){h->ht, h->ht_cap}, sid, n);
}
static void dec_stor(CtHarness *h, int64_t sid) {
  if (sid > 0) EVE_mem_dec_storage_c((coax_v_t_EVM_Mem){&h->evm, 1}, (coax_v_t_EVM_Storage){h->storages, h->storage_cap},
                                     (coax_v_t_EVM_Val){h->slots_buf, h->slot_cap}, (coax_v_t_EVM_Str){h->strs, h->str_cap}, sid);
}
static void push_view(CtHarness *h, int64_t sid, int64_t target_sid, int64_t tid) {
  coax_t_EVM_Val v = {0}; v.type = tid; v.agg_id = target_sid;
  assert(EVE_mem_push_c((coax_v_t_EVM_Mem){&h->evm, 1}, (coax_v_t_EVM_Storage){h->storages, h->storage_cap},
                        (coax_v_t_EVM_Val){h->slots_buf, h->slot_cap}, (coax_v_t_EVM_Str){h->strs, h->str_cap},
                        (coax_v_t_EVM_Holder){h->ht, h->ht_cap}, sid, v) == 0);
}

int main(void) {
  const uint64_t max_slots = CB_slot_limit(), max_cont = CB_container_limit();
  CtHarness h;
  cth_init(&h, (int64_t)max_cont * 4 + 1024, (int64_t)max_slots + 65536, 4096, 65536);
  coax_t_AG_Type tys[19];
  cth_init_prim_types(tys);
  for (int i = 16; i < 19; i++) coax_default_t_AG_Type(&tys[i]);
  tys[16].kind = 11; tys[16].elem = 12;
  tys[17].kind = 10; tys[17].elem = 12; tys[17].length = 8;
  tys[18].kind = 10; tys[18].elem = 17; tys[18].length = 1;
  coax_t_AG_Node nds[8];
  for (int i = 0; i < 8; i++) coax_default_t_AG_Node(&nds[i]);
  coax_t_AG_Loc loc1 = {1, 1, 1};

  {
    int64_t owner = new_stor(&h, loc1);
    assert(owner > 0 && res_stor(&h, owner, 20) == 0);
    assert(h.evm.slots == (uint64_t)h.storages[owner].cap && h.evm.containers == 1);
    EVE_mem_inc_storage_c((coax_v_t_EVM_Storage){h.storages, h.storage_cap}, owner);
    dec_stor(&h, owner);
    assert(h.evm.slots == (uint64_t)h.storages[owner].cap && h.evm.containers == 1);
    dec_stor(&h, owner);
    assert(h.evm.slots == 0 && h.evm.containers == 0);
  }
  {
    int64_t full = new_stor(&h, loc1), another = new_stor(&h, loc1);
    assert(res_stor(&h, full, (int64_t)max_slots) == 0 && h.evm.slots == max_slots);
    assert(res_stor(&h, another, 1) != 0 && h.evm.slots == max_slots && h.storages[another].len == 0);
    dec_stor(&h, another); dec_stor(&h, full);
  }
  assert(h.evm.slots == 0 && h.evm.containers == 0);
  {
    h.evm.slot_limit = 1000; h.evm.container_limit = 100;
    int64_t retained = new_stor(&h, (coax_t_AG_Loc){2, 1, 10});
    assert(res_stor(&h, retained, 80) == 0);
    int64_t rstr = EVE_mem_new_str_c((coax_v_t_EVM_Mem){&h.evm, 1}, (coax_v_t_EVM_Str){h.strs, h.str_cap}, (coax_v_u8){h.str_bytes, h.str_byte_cap}, 12);
    int64_t trans = new_stor(&h, (coax_t_AG_Loc){3, 1, 20});
    assert(res_stor(&h, trans, 120) == 0);
    int64_t tstr = EVE_mem_new_str_c((coax_v_t_EVM_Mem){&h.evm, 1}, (coax_v_t_EVM_Str){h.strs, h.str_cap}, (coax_v_u8){h.str_bytes, h.str_byte_cap}, 40);
    assert(h.evm.peak_slots >= 200);
    dec_stor(&h, trans);
    EVE_mem_dec_str_c((coax_v_t_EVM_Mem){&h.evm, 1}, (coax_v_t_EVM_Str){h.strs, h.str_cap}, tstr);
    h.evm.slot_limit = 100; h.evm.container_limit = 10;
    EVE_mem_reset_peaks_c((coax_v_t_EVM_Mem){&h.evm, 1}, (coax_rv_t_EVM_Storage){h.storages, h.storage_cap}, (coax_v_t_EVM_Holder){h.ht, h.ht_cap});
    assert(h.evm.slots == 80 && h.evm.peak_slots == 80 && h.evm.containers == 1 && h.evm.peak_containers == 1);
    assert(h.evm.string_peak_bytes == 12 && h.evm.string_bytes == 12 && h.evm.at_peak_count > 0 && h.evm.at_failure_count == 0);
    assert(res_stor(&h, retained, 110) != 0 && h.evm.slots == 80 && h.evm.at_failure_count > 0);
    dec_stor(&h, retained);
    EVE_mem_dec_str_c((coax_v_t_EVM_Mem){&h.evm, 1}, (coax_v_t_EVM_Str){h.strs, h.str_cap}, rstr);
    h.evm.slot_limit = max_slots; h.evm.container_limit = max_cont;
    EVE_mem_reset_peaks_c((coax_v_t_EVM_Mem){&h.evm, 1}, (coax_rv_t_EVM_Storage){h.storages, h.storage_cap}, (coax_v_t_EVM_Holder){h.ht, h.ht_cap});
    assert(h.evm.peak_slots == 0 && h.evm.peak_containers == 0 && h.evm.string_peak_bytes == 0);
  }
  {
    int64_t *all = (int64_t *)calloc((size_t)max_cont, sizeof(int64_t));
    for (uint64_t i = 0; i < max_cont; i++) { all[i] = new_stor(&h, loc1); assert(all[i] > 0); }
    assert(new_stor(&h, loc1) < 1 && h.evm.containers == max_cont);
    dec_stor(&h, all[max_cont - 1]);
    all[max_cont - 1] = new_stor(&h, loc1);
    assert(all[max_cont - 1] > 0 && h.evm.containers == max_cont);
    for (uint64_t i = 0; i < max_cont; i++) dec_stor(&h, all[i]);
    free(all);
  }
  for (uint64_t i = 0; i < max_cont * 3; i++) { int64_t e = new_stor(&h, loc1); dec_stor(&h, e); }
  assert(h.evm.live_count == 0 && h.evm.live_head == 0 && h.evm.slots == 0 && h.evm.containers == 0);
  {
    int64_t chain = 0;
    for (int i = 0; i < 50000; i++) {
      int64_t next = new_stor(&h, loc1);
      push_view(&h, next, chain, 16);
      dec_stor(&h, chain);
      chain = next;
    }
    assert(h.evm.containers == 50000);
    dec_stor(&h, chain);
    assert(h.evm.containers == 0 && h.evm.slots == 0 && h.evm.pending_head == 0);
  }
  {
    CtHarness ch; cth_init(&ch, 65536, 131072, 64, 1024);
    int64_t first = new_stor(&ch, loc1), chain = first;
    EVE_mem_inc_storage_c((coax_v_t_EVM_Storage){ch.storages, ch.storage_cap}, first);
    for (int i = 1; i < 50000; i++) {
      int64_t next = new_stor(&ch, loc1);
      push_view(&ch, next, chain, 16);
      dec_stor(&ch, chain);
      chain = next;
    }
    push_view(&ch, first, chain, 16);
    dec_stor(&ch, first); dec_stor(&ch, chain);
    assert(ch.storages[first].rc > 0 && ch.evm.containers == 50000);
    EVE_mem_clear_cycles_c((coax_v_t_EVM_Mem){&ch.evm, 1}, (coax_v_t_EVM_Storage){ch.storages, ch.storage_cap},
                           (coax_v_t_EVM_Val){ch.slots_buf, ch.slot_cap}, (coax_v_t_EVM_Str){ch.strs, ch.str_cap});
    assert(ch.storages[first].rc == 0 && ch.evm.containers == 0 && ch.evm.slots == 0 && ch.evm.pending_head == 0);
    cth_free(&ch);
  }
  {
    int64_t outer = new_stor(&h, loc1), inner = new_stor(&h, loc1);
    assert(EVE_mem_resize_zero_c((coax_v_t_EVM_Mem){&h.evm, 1}, (coax_v_t_EVM_Storage){h.storages, h.storage_cap},
                                 (coax_v_t_EVM_Val){h.slots_buf, h.slot_cap}, (coax_v_t_EVM_Holder){h.ht, h.ht_cap}, inner, 8, 12) == 0);
    push_view(&h, outer, inner, 17);
    coax_t_EVM_Val outer_v = {0}; outer_v.type = 18; outer_v.agg_id = outer;
    uint64_t before = h.evm.slots;
    coax_t_EVE_State st = cth_state(&h, CB_default_steps(), CB_traversal_limit());
    coax_t_EVM_Val copy = EVE_test_clone_c((coax_rv_t_AG_Node){nds, 8}, (coax_rv_t_AG_Type){tys, 19}, (coax_v_t_EVE_State){&st, 1}, outer_v);
    assert(!st.failed && h.evm.slots > before && copy.agg_id != outer && h.slots_buf[h.storages[copy.agg_id].off].agg_id != inner);
    EVE_test_drop_val_c((coax_v_t_EVE_State){&st, 1}, copy);
    assert(h.evm.slots == before);
    int64_t filler = new_stor(&h, loc1);
    assert(res_stor(&h, filler, (int64_t)(max_slots - h.evm.slots - 1)) == 0);
    uint64_t occupied = h.evm.slots;
    coax_t_EVE_State st2 = cth_state(&h, CB_default_steps(), CB_traversal_limit());
    coax_t_EVM_Val copy2 = EVE_test_clone_c((coax_rv_t_AG_Node){nds, 8}, (coax_rv_t_AG_Type){tys, 19}, (coax_v_t_EVE_State){&st2, 1}, outer_v);
    assert(st2.failed && st2.limit_kind == 4 && copy2.agg_id == 0 && h.evm.slots == occupied);
    dec_stor(&h, filler); dec_stor(&h, inner); dec_stor(&h, outer);
  }
  cth_free(&h);
  return 0;
}
