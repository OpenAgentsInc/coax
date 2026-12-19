// Unbounded symbolic verification (`#prove` / `coax prove`) and inductive loop
// `#invariant(...)` discharge backed by `lib/compiler/prover/vcg.coax`
// (e-graph congruence closure + Presburger omega + QF_AUFBV bitblaster/CDCL).

namespace coax {

enum class OblKind : uint8_t {
  assert_stmt,
  no_traps,
  loop_inv_entry,
  loop_inv_pres,
  decreases_nonneg,
  decreases_step,
  callee_requires,
  struct_invariant,
  proc_ensures,
};

struct ProveVarMeta {
  std::string name;
  Type type = nullptr;
  uint32_t width = 64;
  bool is_signed = false;
  bool is_bool = false;
  bool is_param = false;
  bool is_slice_len = false;
  int32_t slice_arr_id = -1;
  int32_t opt_val_vid = -1;     // for T?: payload variable ID when this var is `has_val` (width 1)
  bool is_internal = false;     // havoc/call result temporaries not shown as top-level params
};

struct ProveArrMeta {
  std::string param_name;
  Type elem_type = nullptr;
  uint32_t elem_width = 8;
  bool elem_signed = false;
  int32_t len_vid = -1;
  int32_t fixed_len = -1;       // >= 0 for fixed [N]T, -1 for []T / string
  bool is_string = false;
};

struct ProveObligation {
  OblKind kind = OblKind::assert_stmt;
  Loc loc{};
  std::string description;
  int32_t cond_node = -1;       // boolean PV_Node index that MUST hold when path_cond holds
  int32_t path_node = -1;       // boolean PV_Node index for path assumption
};

}  // namespace coax
#include "prove_dag.cpp"
#include "prove_vcg.cpp"
#include "prove_expr.cpp"
#include "prove_ops.cpp"
#include "prove_stmt.cpp"
#include "prove_loops.cpp"
#include "prove_cex.cpp"
namespace coax {

#ifndef COAX_BOOTSTRAP_IMPORTER

static void mark_proc_traps_proved(const ProcDecl *p, TrapElidePlan *plan) {
  if (!p || !p->body || !plan) return;
  std::function<void(const Expr *)> walk_e = [&](const Expr *e) {
    if (!e) return;
    plan->no_trap_exprs.insert(e);
    plan->elided_exprs.insert(e);
    plan->proved_call_decreases.insert(e);
    walk_e(e->lhs);
    walk_e(e->rhs);
    walk_e(e->third);
    for (const Expr *a : e->args) walk_e(a);
    for (const FieldInit &fi : e->fields) walk_e(fi.value);
  };
  std::function<void(const Stmt *)> walk_s = [&](const Stmt *s) {
    if (!s) return;
    if (s->kind == StmtKind::assign) {
      plan->no_trap_assigns.insert(s);
      plan->elided_assigns.insert(s);
    }
    if (s->kind == StmtKind::assert_) plan->proved_asserts.insert(s);
    if (s->decreases.count > 0) plan->proved_while_decreases.insert(s);
    if (s->invariants.count > 0) plan->proved_loop_invariants.insert(s);
    walk_e(s->expr);
    walk_e(s->expr2);
    walk_e(s->target);
    for (const Expr *d : s->decreases) walk_e(d);
    for (const ContractClause &inv : s->invariants) walk_e(inv.expr);
    for (const Stmt *ch : s->body) walk_s(ch);
    for (const SwitchCase *arm : s->cases) {
      if (!arm) continue;
      walk_e(arm->enum_pattern);
      walk_s(arm->body);
    }
    walk_s(s->then_);
    walk_s(s->else_);
  };
  for (const ContractClause &c : p->contracts) walk_e(c.expr);
  for (const Expr *d : p->decreases) walk_e(d);
  walk_s(p->body);
}

static bool prove_single_proc(File *file, const ProcDecl *p, const EmitOptions &opts,
                              uint32_t *obligations_out, uint64_t *steps_out, bool *cached_out) {
  using namespace prove_detail;
  const std::string cache_key = cutoff_prove_verdict_key(file, p, opts);
  uint32_t cached_obls = 0;
  uint64_t cached_steps = 0;
  if (!cache_key.empty() && cutoff_lookup_prove_verdict(cache_key, &cached_obls, &cached_steps)) {
    if (obligations_out) *obligations_out = cached_obls;
    if (steps_out) *steps_out = cached_steps;
    if (cached_out) *cached_out = true;
    return true;
  }

  VcgCtx ctx;
  ctx.file = file;
  ctx.root_proc = p;
  ctx.opts = opts;

  SsaState entry_st;
  entry_st.path_cond = ctx.dag.n_true;
  entry_st.reachable = true;

  std::vector<std::pair<Param, SymVal>> param_syms;
  for (const Param &prm : p->params) {
    SymVal pv = ctx.fresh_sym_val(prm.type, to_std(prm.name), true, false, &entry_st, prm.loc);
    entry_st.locals[to_std(prm.name)] = pv;
    param_syms.push_back({prm, pv});
  }

  // Assume `#requires(...)` preconditions sequentially:
  for (const ContractClause &c : p->contracts) {
    if (c.ensures) continue;
    SymVal rv = ctx.lower_expr(c.expr, &entry_st, nullptr, p->no_traps || p->total);
    if (rv.kind == SymVal::Scalar && rv.width == 1) {
      entry_st.path_cond = ctx.dag.mk_and(entry_st.path_cond, rv.node);
      if (entry_st.path_cond == ctx.dag.n_false) entry_st.reachable = false;
    }
  }
  if (!ctx.slice_sum_uses.empty() && entry_st.reachable) {
    for (const auto &[prm, pv] : param_syms) {
      Type pt = VcgCtx::phys_type(prm.type);
      if (pv.kind != SymVal::View || !pt) continue;
      Type elem_t = VcgCtx::phys_type(pt->kind == TypeKind::string_ ? &T_U8 : pt->elem);
      if (!elem_t || elem_t->kind != TypeKind::struct_ || !elem_t->struct_decl || elem_t->struct_decl->invariants.count == 0)
        continue;
      SsaState pst; pst.path_cond = ctx.dag.n_true;
      SymVal gel = ctx.fresh_sym_val(elem_t, "$entry_sp", false, true, &pst, p->loc);
      std::vector<int32_t> leaves;
      flatten_leaves(gel, &leaves);
      if (leaves.size() != pv.base_aids.size()) continue;
      for (size_t c = 0; c < pv.base_aids.size(); ++c) {
        int32_t aid = pv.base_aids[c];
        if (ctx.dag.arrs[(size_t)aid].elem_width != 64) continue;
        for (const auto &su : ctx.slice_sum_uses) {
          if (su.aid != aid) continue;
          int32_t nvc = ctx.dag.mk_and(pst.path_cond, ctx.dag.mk_not(ctx.dag.mk_bin(PV_SLE, 1, ctx.dag.c_bv(0, 64), leaves[c])));
          ConeMapping cm = ctx.dag.extract_cone(nvc);
          if (!cm.overflow) {
            std::vector<uint64_t> vm(std::max<size_t>(1, cm.sub_vid_to_global.size()), 0);
            std::vector<coax_t_PV_ReadWitness> rm(4);
            if (PV_solve({cm.nodes.data(), (int64_t)cm.nodes.size()}, cm.root, (int64_t)cm.sub_vid_to_global.size(), 512,
                         {vm.data(), (int64_t)vm.size()}, {rm.data(), (int64_t)rm.size()}).status == PV_ST_UNSAT) {
              entry_st.path_cond = ctx.dag.mk_and(entry_st.path_cond, ctx.dag.mk_bin(PV_SLE, 1, ctx.dag.c_bv(0, 64), su.sum_node));
            }
          }
        }
      }
    }
  }

  // Procedure-level `#decreases(...)` non-negativity at entry:
  for (const Expr *d : p->decreases) {
    SymVal dv = ctx.lower_expr(d, &entry_st, nullptr, true);
    if (dv.kind == SymVal::Scalar && dv.is_signed) {
      ctx.add_obl(entry_st, OblKind::decreases_nonneg, p->decreases_loc.line ? p->decreases_loc : p->loc,
                  ctx.dag.mk_bin(PV_SLE, 1, ctx.dag.c_bv(0, dv.width), dv.node),
                  "procedure #decreases non-negativity at entry");
    }
  }

  const SsaState orig_entry_st = entry_st;
  SsaState body_st = entry_st;
  std::vector<ReturnEdge> rets;
  lower_stmt_impl(ctx, p->body, &body_st, &rets, nullptr, nullptr, nullptr, &orig_entry_st);
  if (body_st.reachable) {
    rets.push_back({body_st.path_cond, ctx.default_sym_val(&T_VOID, &body_st, p->loc), body_st});
  }

  // Emit return `struct #invariant`, writable-slice `struct #invariant`, and `#ensures` obligations:
  for (ReturnEdge &re : rets) {
    if (re.cond == ctx.dag.n_false || ctx.unsupported) continue;
    re.post_state.path_cond = re.cond;
    re.post_state.reachable = true;
    ctx.check_struct_invariants(re.val, &re.post_state, p->loc, "return from '" + to_std(p->name) + "'");

    // Check struct invariants on any element written to a writable slice parameter:
    for (const auto &[prm, pv] : param_syms) {
      Type pt = VcgCtx::phys_type(prm.type);
      if (!pt || pt->kind != TypeKind::view || pt->length != 0 || pv.kind != SymVal::View) continue;
      Type elem_t = VcgCtx::phys_type(pt->elem);
      if (!elem_t || elem_t->kind != TypeKind::struct_ || !elem_t->struct_decl || elem_t->struct_decl->invariants.count == 0)
        continue;
      std::unordered_set<int32_t> checked_idxs;
      for (const StoreOp &sop : re.post_state.store_log) {
        bool belongs = false;
        for (int32_t aid : pv.base_aids) if (aid == sop.aid) { belongs = true; break; }
        if (belongs && checked_idxs.insert(sop.idx_node).second) {
          int32_t rel_idx = ctx.dag.mk_bin(PV_BV_SUB, 64, sop.idx_node, pv.offset_node);
          SymVal elem = ctx.read_view_elem(pv, rel_idx, &re.post_state, p->loc);
          ctx.check_struct_invariants(elem, &re.post_state, p->loc, "writable slice '" + to_std(prm.name) + "' on exit");
        }
      }
    }

    int32_t ens_num = 0;
    for (const ContractClause &c : p->contracts) {
      if (!c.ensures) continue;
      ++ens_num;
      SsaState ens_st = re.post_state;
      ens_st.locals = orig_entry_st.locals;
      if (p->ret != &T_VOID) ens_st.locals["result"] = re.val;
      SymVal ev = ctx.lower_expr(c.expr, &ens_st, &orig_entry_st, true);
      if (ev.kind == SymVal::Scalar && ev.width == 1) {
        ctx.add_obl(re.post_state, OblKind::proc_ensures, c.loc, ev.node,
                    "#ensures clause " + std::to_string(ens_num) + " of '" + to_std(p->name) + "'");
      }
    }
  }

  if (ctx.unsupported) {
    error_at(file->src, ctx.unsupported_loc, "E0937",
             "#prove procedure '" + to_std(p->name) + "' uses construct outside decidable solver fragment: " + ctx.unsupported_reason,
             "extract unsupported operations behind a contract-annotated helper or use #forall");
    return false;
  }

  uint64_t rem_steps = opts.prove_steps;
  uint64_t total_steps = 0;
  const uint32_t obl_count = (uint32_t)ctx.obligations.size();

  // Sound non-negative / pointwise-ordered slice-sum instantiation lemmas when `slice_sum_uses` are present:
  int32_t sum_axioms = ctx.dag.n_true;
  if (!ctx.slice_sum_uses.empty()) {
    // Check which slice columns are provably `>= 0` (and which column pairs satisfy `0 <= col_a <= col_b`)
    // under parameter struct invariants!
    std::unordered_set<int32_t> nonneg_aids;
    std::vector<std::pair<int32_t, int32_t>> ordered_aid_pairs; // col_lo <= col_hi
    for (const auto &[prm, pv] : param_syms) {
      Type pt = VcgCtx::phys_type(prm.type);
      if (pv.kind != SymVal::View || !pt) continue;
      Type elem_t = VcgCtx::phys_type(pt->kind == TypeKind::string_ ? &T_U8 : pt->elem);
      if (!elem_t || elem_t->kind != TypeKind::struct_ || !elem_t->struct_decl || elem_t->struct_decl->invariants.count == 0)
        continue;
      SsaState probe_st;
      probe_st.path_cond = ctx.dag.n_true;
      SymVal generic_el = ctx.fresh_sym_val(elem_t, "$sum_probe", false, true, &probe_st, p->loc);
      std::vector<int32_t> el_leaves;
      flatten_leaves(generic_el, &el_leaves);
      if (el_leaves.size() != pv.base_aids.size()) continue;
      auto quick_valid = [&](int32_t goal) -> bool {
        int32_t nvc = ctx.dag.mk_and(probe_st.path_cond, ctx.dag.mk_not(goal));
        if (nvc == ctx.dag.n_false) return true;
        ConeMapping cm = ctx.dag.extract_cone(nvc);
        if (cm.overflow) return false;
        std::vector<uint64_t> vm(std::max<size_t>(1, cm.sub_vid_to_global.size()), 0);
        std::vector<coax_t_PV_ReadWitness> rm(4);
        auto r = PV_solve({cm.nodes.data(), (int64_t)cm.nodes.size()}, cm.root,
                          (int64_t)cm.sub_vid_to_global.size(), 512,
                          {vm.data(), (int64_t)vm.size()}, {rm.data(), (int64_t)rm.size()});
        return r.status == PV_ST_UNSAT;
      };
      for (size_t c = 0; c < pv.base_aids.size(); ++c) {
        int32_t aid = pv.base_aids[c];
        bool used = false;
        for (const auto &su : ctx.slice_sum_uses) if (su.aid == aid) { used = true; break; }
        if (!used || ctx.dag.arrs[(size_t)aid].elem_width != 64) continue;
        if (quick_valid(ctx.dag.mk_bin(PV_SLE, 1, ctx.dag.c_bv(0, 64), el_leaves[c]))) {
          nonneg_aids.insert(aid);
        }
      }
      for (size_t c1 = 0; c1 < pv.base_aids.size(); ++c1) {
        int32_t a1 = pv.base_aids[c1];
        if (!nonneg_aids.count(a1)) continue;
        for (size_t c2 = 0; c2 < pv.base_aids.size(); ++c2) {
          int32_t a2 = pv.base_aids[c2];
          if (c1 == c2 || !nonneg_aids.count(a2)) continue;
          if (quick_valid(ctx.dag.mk_bin(PV_SLE, 1, el_leaves[c1], el_leaves[c2]))) {
            ordered_aid_pairs.push_back({a1, a2});
          }
        }
      }
    }

    for (const auto &su : ctx.slice_sum_uses) {
      int32_t zero_c = ctx.dag.mk_bin(PV_EQ, 1, su.count_node, ctx.dag.c_bv(0, 64));
      sum_axioms = ctx.dag.mk_and(sum_axioms, ctx.dag.mk_imp(zero_c, ctx.dag.mk_bin(PV_EQ, 1, su.sum_node, ctx.dag.c_bv(0, 64))));
      if (!nonneg_aids.count(su.aid)) continue;
      // 1. Sum of non-negative elements is >= 0:
      sum_axioms = ctx.dag.mk_and(sum_axioms, ctx.dag.mk_bin(PV_SLE, 1, ctx.dag.c_bv(0, 64), su.sum_node));
      int32_t hi = ctx.dag.mk_bin(PV_BV_ADD, 64, su.offset_node, su.count_node);
      // 2. Every in-bounds element `idx` satisfies `select(arr, idx) <= sum`:
      std::vector<int32_t> idxs;
      for (const auto &[baid, pidx] : ctx.base_select_sites)
        if (baid == su.aid) idxs.push_back(pidx);
      for (int32_t idx : idxs) {
        int32_t in_r = ctx.dag.mk_and(ctx.dag.mk_bin(PV_SLE, 1, su.offset_node, idx), ctx.dag.mk_bin(PV_SLT, 1, idx, hi));
        int32_t sel = ctx.dag.mk_select(64, ctx.dag.arr_node(su.aid), idx);
        sum_axioms = ctx.dag.mk_and(sum_axioms, ctx.dag.mk_imp(in_r, ctx.dag.mk_bin(PV_SLE, 1, sel, su.sum_node)));
      }
      // 3. Pointwise dominance `0 <= col_lo <= col_hi` implies residual dominance `sum_lo - col_lo[idx] <= sum_hi - col_hi[idx]`:
      for (const auto &[a_lo, a_hi] : ordered_aid_pairs) {
        if (a_lo != su.aid) continue;
        for (const auto &su_hi : ctx.slice_sum_uses) {
          if (su_hi.aid == a_hi && su_hi.offset_node == su.offset_node && su_hi.count_node == su.count_node) {
            sum_axioms = ctx.dag.mk_and(sum_axioms, ctx.dag.mk_bin(PV_SLE, 1, su.sum_node, su_hi.sum_node));
            for (int32_t idx : idxs) {
              int32_t in_r = ctx.dag.mk_and(ctx.dag.mk_bin(PV_SLE, 1, su.offset_node, idx), ctx.dag.mk_bin(PV_SLT, 1, idx, hi));
              int32_t sel_lo = ctx.dag.mk_select(64, ctx.dag.arr_node(a_lo), idx);
              int32_t sel_hi = ctx.dag.mk_select(64, ctx.dag.arr_node(a_hi), idx);
              int32_t rem_lo = ctx.dag.mk_bin(PV_BV_SUB, 64, su.sum_node, sel_lo);
              int32_t rem_hi = ctx.dag.mk_bin(PV_BV_SUB, 64, su_hi.sum_node, sel_hi);
              int32_t no_ovf_lo = ctx.dag.mk_not(ctx.dag.mk_bin(PV_SUB_OVF_S, 1, su.sum_node, sel_lo));
              int32_t no_ovf_hi = ctx.dag.mk_not(ctx.dag.mk_bin(PV_SUB_OVF_S, 1, su_hi.sum_node, sel_hi));
              sum_axioms = ctx.dag.mk_and(sum_axioms, ctx.dag.mk_imp(in_r,
                           ctx.dag.mk_and(ctx.dag.mk_and(no_ovf_lo, no_ovf_hi), ctx.dag.mk_bin(PV_SLE, 1, rem_lo, rem_hi))));
            }
          }
        }
      }
    }
  }

  for (const ProveObligation &obl : ctx.obligations) {
    const bool use_sum_ax = (sum_axioms != ctx.dag.n_true);
    int32_t base_path = use_sum_ax ? ctx.dag.mk_and(obl.path_node, sum_axioms) : obl.path_node;
    auto [prep_path, prep_goal] = ctx.dag.prepare_vc_pair(base_path, obl.cond_node);
    if (prep_goal == ctx.dag.n_true || prep_path == ctx.dag.n_false) continue;

    int32_t full_neg_vc = ctx.dag.mk_and(prep_path, ctx.dag.mk_not(prep_goal));
    if (full_neg_vc == ctx.dag.n_false) continue;

    int32_t sliced_path = ctx.dag.slice_relevant_path(prep_path, prep_goal);
    int32_t sliced_neg_vc = ctx.dag.mk_and(sliced_path, ctx.dag.mk_not(prep_goal));
    if (sliced_neg_vc == ctx.dag.n_false) continue;

    auto run_cone = [&](int32_t target_ir, ConeMapping *cone_out, std::vector<uint64_t> *vm_out,
                        std::vector<coax_t_PV_ReadWitness> *rm_out) -> coax_t_PV_Result {
      *cone_out = ctx.dag.extract_cone(target_ir, prep_goal);
      if (cone_out->overflow) return coax_t_PV_Result{PV_ST_INVALID, 0, 0, 0};
      vm_out->assign(std::max<size_t>(1, cone_out->sub_vid_to_global.size()), 0);
      rm_out->assign(DAG_MAX_CONE_READS, {});
      coax_t_PV_Result r = PV_solve(
          {cone_out->nodes.data(), (int64_t)cone_out->nodes.size()},
          cone_out->root,
          (int64_t)cone_out->sub_vid_to_global.size(),
          rem_steps,
          {vm_out->data(), (int64_t)vm_out->size()},
          {rm_out->data(), (int64_t)rm_out->size()});
      total_steps += r.steps_used;
      rem_steps = (r.steps_used < rem_steps) ? (rem_steps - r.steps_used) : 0;
      return r;
    };

    if (rem_steps == 0) {
      error_at(file->src, obl.loc.line ? obl.loc : p->loc, "E0937",
               "#prove exceeded --prove-steps budget (" + std::to_string(opts.prove_steps) + ") on " + obl.description,
               "increase --prove-steps N or add intermediate #assert / helper lemmas");
      return false;
    }

    ConeMapping cone;
    std::vector<uint64_t> var_model;
    std::vector<coax_t_PV_ReadWitness> read_model;
    coax_t_PV_Result res = run_cone(sliced_neg_vc, &cone, &var_model, &read_model);
    if (res.status == PV_ST_UNSAT) continue;
    // If sliced cone was SAT (or overflowed), verify against full path_node so dead branches stay UNSAT
    // and any real counterexample satisfies 100% of preconditions!
    if (sliced_neg_vc != full_neg_vc && rem_steps > 0 && res.status == PV_ST_SAT) {
      coax_t_PV_Result full_res = run_cone(full_neg_vc, &cone, &var_model, &read_model);
      if (full_res.status == PV_ST_UNSAT) continue;
      res = full_res;
    }
    if (cone.overflow) {
      error_at(file->src, obl.loc.line ? obl.loc : p->loc, "E0937",
               "#prove obligation (" + obl.description + ") exceeded solver DAG capacity",
               "split '" + to_std(p->name) + "' into smaller modular #prove lemmas");
      return false;
    }
    if (res.status == PV_ST_INVALID) {
      error_at(file->src, obl.loc.line ? obl.loc : p->loc, "E0937",
               "#prove obligation (" + obl.description + ") produced an unsupported solver term",
               "simplify expression or split into modular #prove lemmas");
      return false;
    }
    if (res.status != PV_ST_SAT) {
      error_at(file->src, obl.loc.line ? obl.loc : p->loc, "E0937",
               "#prove obligation (" + obl.description + ") exceeded --prove-steps budget (" + std::to_string(opts.prove_steps) + ")",
               "increase --prove-steps N or refactor into modular #prove lemmas");
      return false;
    }

    // Shrink counterexample slice lengths and loop-havoc counters toward 0..2 when possible so
    // emitted `#test` reproducers are tiny and trigger on the earliest loop iteration:
    if (rem_steps >= 4096) {
      int32_t shrunk_vc = full_neg_vc;
      std::vector<std::pair<int32_t, uint64_t>> shrink_targets;
      for (size_t sv = 0; sv < cone.sub_vid_to_global.size(); ++sv) {
        int32_t gvid = cone.sub_vid_to_global[sv];
        const auto &vm = ctx.dag.vars[(size_t)gvid];
        if ((vm.is_slice_len || (vm.is_internal && vm.width == 64)) && var_model[sv] != 0)
          shrink_targets.push_back({gvid, var_model[sv]});
      }
      for (auto [gvid, orig_v] : shrink_targets) {
        (void)orig_v;
        const auto &vm = ctx.dag.vars[(size_t)gvid];
        for (uint64_t bound : {uint64_t(0), uint64_t(1), uint64_t(2)}) {
          int32_t vn = ctx.dag.var_node(gvid);
          int32_t cnd = (bound == 0) ? ctx.dag.mk_bin(PV_EQ, 1, vn, ctx.dag.c_bv(0, vm.width))
                                     : ctx.dag.mk_bin(PV_ULE, 1, vn, ctx.dag.c_bv(bound, vm.width));
          int32_t cand_vc = ctx.dag.mk_and(shrunk_vc, cnd);
          if (cand_vc == ctx.dag.n_false) continue;
          ConeMapping sc;
          std::vector<uint64_t> svm;
          std::vector<coax_t_PV_ReadWitness> srm;
          uint64_t saved_rem = rem_steps;
          rem_steps = std::min<uint64_t>(saved_rem, 8192);
          coax_t_PV_Result sr = run_cone(cand_vc, &sc, &svm, &srm);
          uint64_t used = std::min<uint64_t>(saved_rem, 8192) - rem_steps;
          rem_steps = (used < saved_rem) ? (saved_rem - used) : 0;
          if (sr.status == PV_ST_SAT && !sc.overflow) {
            shrunk_vc = cand_vc;
            cone = std::move(sc);
            var_model = std::move(svm);
            read_model = std::move(srm);
            res = sr;
            break;
          }
        }
      }
    }

    ModelData mdl;
    for (size_t sv = 0; sv < cone.sub_vid_to_global.size(); ++sv) {
      mdl.var_bits[cone.sub_vid_to_global[sv]] = var_model[sv];
    }
    for (int64_t ri = 0; ri < res.read_count && (size_t)ri < read_model.size(); ++ri) {
      int64_t said = read_model[(size_t)ri].arr_id;
      if (said >= 0 && (size_t)said < cone.sub_aid_to_global.size()) {
        int32_t gaid = cone.sub_aid_to_global[(size_t)said];
        mdl.arr_reads[{gaid, read_model[(size_t)ri].idx_bits}] = read_model[(size_t)ri].val_bits;
      }
    }

    std::string bindings, test_snippet;
    format_counterexample(ctx, p, param_syms, mdl, &bindings, &test_snippet);
    const char *err_code = (obl.kind == OblKind::loop_inv_entry || obl.kind == OblKind::loop_inv_pres) ? "E0935" : "E0936";
    std::string msg = "#prove falsified " + obl.description + " in '" + to_std(p->name) + "'";
    if (!bindings.empty()) msg += " — counterexample: " + bindings;
    error_at(file->src, obl.loc.line ? obl.loc : p->loc, err_code, msg,
             "reproduce with:\n" + test_snippet);
    return false;
  }

  if (!cache_key.empty()) cutoff_save_prove_verdict(cache_key, obl_count, total_steps);
  if (obligations_out) *obligations_out = obl_count;
  if (steps_out) *steps_out = total_steps;
  if (cached_out) *cached_out = false;
  return true;
}

#endif  // !COAX_BOOTSTRAP_IMPORTER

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
  bool all_ok = true;
  std::unordered_set<const ProcDecl *> failed_origins;
  struct ProcReport {
    std::string name;
    bool ok = false;
    bool cached = false;
    uint32_t obligations = 0;
    uint64_t steps = 0;
  };
  std::vector<ProcReport> reports;

  for (const ProcDecl *p : file->procs) {
    if (!p || p->generic || p->foreign || !p->body) continue;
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
    bool ok = prove_single_proc(file, p, opts, &obls, &steps, &cached);
    if (ok && file->trap_elide) mark_proc_traps_proved(p, file->trap_elide.get());
    if (!ok) {
      all_ok = false;
      if (p->origin) failed_origins.insert(p->origin);
    }
    if (verbose_report || json_report) {
      reports.push_back({pname, ok, cached, obls, steps});
    }
  }

  if (!only_proc.empty() && reports.empty() && (verbose_report || json_report)) {
    fprintf(stderr, "coax: no procedure matching '%s'\n", only_proc.c_str());
    return false;
  }

  if (json_report && !g_diagnostics_json) {
    std::string out = "{\"schema\":\"coax.prove.v1\",\"ok\":" + std::string(all_ok ? "true" : "false") + ",\"procedures\":[";
    for (size_t i = 0; i < reports.size(); ++i) {
      const auto &r = reports[i];
      if (i > 0) out += ",";
      out += "{\"name\":" + json_string(r.name) + ",\"status\":\"" + (r.ok ? "PROVED" : "FAILED") +
             "\",\"cached\":" + (r.cached ? "true" : "false") +
             ",\"obligations\":" + std::to_string(r.obligations) +
             ",\"steps\":" + std::to_string(r.steps) + "}";
    }
    out += "]}\n";
    fwrite(out.data(), 1, out.size(), stdout);
  } else if (verbose_report && all_ok && !g_json_errors) {
    for (const auto &r : reports) {
      fprintf(stdout, "proved %s (%u obligation%s, %llu step%s%s)\n",
              r.name.c_str(), r.obligations, r.obligations == 1 ? "" : "s",
              (unsigned long long)r.steps, r.steps == 1 ? "" : "s",
              r.cached ? ", cached" : "");
    }
  }
  return all_ok;
#endif
}

}  // namespace coax
