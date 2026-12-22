/* Shared C11 ASan/UBSan test harness for #authority evaluator memory/strings/traversal (R25, #34). */
#ifndef COAX_CT_EVAL_HARNESS_H
#define COAX_CT_EVAL_HARNESS_H
#include "budget.h"
#include "eval-pass.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  coax_t_EVM_Mem evm;
  int64_t frozen_count;
  coax_t_EVM_Storage *storages; int64_t storage_cap;
  coax_t_EVM_Val *slots_buf;    int64_t slot_cap;
  coax_t_EVM_Str *strs;         int64_t str_cap;
  uint8_t *str_bytes;           int64_t str_byte_cap;
  coax_t_EVM_Holder *ht;        int64_t ht_cap;
  coax_t_EVM_Val *frozen_vals;  int64_t frozen_cap;
  uint8_t const_state[64], struct_defs[64], slot_resolved[64], text_buf[65536];
  int32_t local_slots[64];
  int64_t scc_reps[64], workers[4], active_procs[64], prof_frames[64], executed[64], committed[64], ast_stack[512];
  coax_t_EVE_Local *locals;
  coax_t_EVM_Val *old_vals;
  coax_t_EVE_DecVal *dec_vals;
  coax_t_AG_Loc calls[64];
  coax_t_EVE_OpenCost open_costs[64];
  coax_t_EVE_CostRow costs[128];
  coax_t_EVE_ProfRow prof_rows[64];
  coax_t_EVE_OptNote notes[64];
  coax_t_EVE_TxLog tx_logs[64];
  coax_t_EVE_TxSeen tx_seen[64];
  coax_t_EVE_TxWork tx_work[64];
  coax_t_EVE_LentCheck lent_checks[64];
} CtHarness;

static void cth_init_prim_types(coax_t_AG_Type *tys) {
  /* 0:invalid, 1:void, 2:bool, 3:string, 4:untyped_int, 5:untyped_float, 6:f32, 7:f64, 8..11:s8..s64, 12..15:u8..u64 */
  static const uint8_t kinds[16] = {0, 1, 4, 5, 6, 7, 3, 3, 2, 2, 2, 2, 2, 2, 2, 2};
  static const uint32_t bits[16] = {0, 0, 1, 0, 0, 0, 32, 64, 8, 16, 32, 64, 8, 16, 32, 64};
  for (int i = 0; i < 16; i++) {
    coax_default_t_AG_Type(&tys[i]);
    tys[i].kind = kinds[i];
    tys[i].bits = bits[i];
    tys[i].is_signed = (i >= 8 && i <= 11);
  }
}

static void cth_init(CtHarness *h, int64_t stor_cap, int64_t slot_cap, int64_t str_cap, int64_t sbyte_cap) {
  memset(h, 0, sizeof(*h));
  coax_default_t_EVM_Mem(&h->evm);
  h->evm.slot_limit = CB_slot_limit();
  h->evm.container_limit = CB_container_limit();
  h->evm.string_limit = CB_string_live_limit();
  h->storage_cap = stor_cap; h->storages = (coax_t_EVM_Storage *)calloc((size_t)stor_cap, sizeof(coax_t_EVM_Storage));
  h->slot_cap = slot_cap;    h->slots_buf = (coax_t_EVM_Val *)calloc((size_t)slot_cap, sizeof(coax_t_EVM_Val));
  h->str_cap = str_cap;      h->strs = (coax_t_EVM_Str *)calloc((size_t)str_cap, sizeof(coax_t_EVM_Str));
  h->str_byte_cap = sbyte_cap; h->str_bytes = (uint8_t *)calloc((size_t)sbyte_cap, 1);
  h->ht_cap = 4096;          h->ht = (coax_t_EVM_Holder *)calloc(4096, sizeof(coax_t_EVM_Holder));
  h->frozen_cap = 256;       h->frozen_vals = (coax_t_EVM_Val *)calloc(256, sizeof(coax_t_EVM_Val));
  h->locals = (coax_t_EVE_Local *)calloc(1024, sizeof(coax_t_EVE_Local));
  h->old_vals = (coax_t_EVM_Val *)calloc(256, sizeof(coax_t_EVM_Val));
  h->dec_vals = (coax_t_EVE_DecVal *)calloc(256, sizeof(coax_t_EVE_DecVal));
  assert(h->storages && h->slots_buf && h->strs && h->str_bytes && h->ht && h->frozen_vals && h->locals && h->old_vals && h->dec_vals);
}

static void cth_free(CtHarness *h) {
  EVE_mem_clear_cycles_c((coax_v_t_EVM_Mem){&h->evm, 1}, (coax_v_t_EVM_Storage){h->storages, h->storage_cap},
                         (coax_v_t_EVM_Val){h->slots_buf, h->slot_cap}, (coax_v_t_EVM_Str){h->strs, h->str_cap});
  for (int64_t i = 0; i < h->frozen_count; i++) {
    coax_t_EVM_Val fv = h->frozen_vals[i];
    if (fv.agg_id > 0) EVE_mem_dec_storage_c((coax_v_t_EVM_Mem){&h->evm, 1}, (coax_v_t_EVM_Storage){h->storages, h->storage_cap},
                                             (coax_v_t_EVM_Val){h->slots_buf, h->slot_cap}, (coax_v_t_EVM_Str){h->strs, h->str_cap}, fv.agg_id);
    if (fv.str_id > 0) EVE_mem_dec_str_c((coax_v_t_EVM_Mem){&h->evm, 1}, (coax_v_t_EVM_Str){h->strs, h->str_cap}, fv.str_id);
  }
  free(h->storages); free(h->slots_buf); free(h->strs); free(h->str_bytes);
  free(h->ht); free(h->frozen_vals); free(h->locals); free(h->old_vals); free(h->dec_vals);
}

static coax_t_EVE_State cth_state(CtHarness *h, uint64_t max_steps, uint64_t trav_lim) {
  coax_t_EVE_State st;
  coax_default_t_EVE_State(&st);
  st.mem = (coax_v_t_EVM_Mem){&h->evm, 1};
  st.storages = (coax_v_t_EVM_Storage){h->storages, h->storage_cap};
  st.slots_buf = (coax_v_t_EVM_Val){h->slots_buf, h->slot_cap};
  st.strs = (coax_v_t_EVM_Str){h->strs, h->str_cap};
  st.str_bytes = (coax_v_u8){h->str_bytes, h->str_byte_cap};
  st.ht = (coax_v_t_EVM_Holder){h->ht, h->ht_cap};
  st.frozen_vals = (coax_v_t_EVM_Val){h->frozen_vals, h->frozen_cap};
  st.frozen_count = (coax_v_s64){&h->frozen_count, 1};
  st.const_state = (coax_v_u8){h->const_state, 64};
  st.struct_defs = (coax_v_u8){h->struct_defs, 64};
  st.slot_resolved = (coax_v_u8){h->slot_resolved, 64};
  st.local_slots = (coax_v_s32){h->local_slots, 64};
  st.scc_reps = (coax_rv_s64){h->scc_reps, 64};
  st.workers = (coax_rv_s64){h->workers, 4};
  st.locals = (coax_v_t_EVE_Local){h->locals, 1024};
  st.old_vals = (coax_v_t_EVM_Val){h->old_vals, 256};
  st.dec_vals = (coax_v_t_EVE_DecVal){h->dec_vals, 256};
  st.calls = (coax_v_t_AG_Loc){h->calls, 64};
  st.active_procs = (coax_v_s64){h->active_procs, 64};
  st.open_costs = (coax_v_t_EVE_OpenCost){h->open_costs, 64};
  st.costs = (coax_v_t_EVE_CostRow){h->costs, 128};
  st.prof_frames = (coax_v_s64){h->prof_frames, 64};
  st.prof_rows = (coax_v_t_EVE_ProfRow){h->prof_rows, 64};
  st.executed = (coax_v_s64){h->executed, 64};
  st.committed = (coax_v_s64){h->committed, 64};
  st.notes = (coax_v_t_EVE_OptNote){h->notes, 64};
  st.text_buf = (coax_v_u8){h->text_buf, 65536};
  st.tx_logs = (coax_v_t_EVE_TxLog){h->tx_logs, 64};
  st.tx_seen = (coax_v_t_EVE_TxSeen){h->tx_seen, 64};
  st.tx_work = (coax_v_t_EVE_TxWork){h->tx_work, 64};
  st.lent_checks = (coax_v_t_EVE_LentCheck){h->lent_checks, 64};
  st.ast_stack = (coax_v_s64){h->ast_stack, 512};
  st.max_steps = max_steps;
  st.traversal_limit = trav_lim;
  st.quiet = 1;
  st.compile_time_phase = 1;
  return st;
}
#endif
