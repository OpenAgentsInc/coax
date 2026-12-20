// Statement SSA lowering and inductive loop-cut verification (`while`, `for_range`, `for_each`).

namespace coax::prove_detail {

#ifndef COAX_BOOTSTRAP_IMPORTER

static void merge_state_list(VcgCtx &ctx, const SsaState &base, const std::vector<SsaState> &states, SsaState *out) {
  std::vector<SsaState> live;
  for (const auto &s : states) if (s.reachable && s.path_cond != ctx.dag.n_false) live.push_back(s);
  if (live.empty()) { *out = base; out->reachable = false; out->path_cond = ctx.dag.n_false; return; }
  SsaState acc = live[0];
  for (size_t i = 1; i < live.size(); ++i) {
    // Under live[i].path_cond U acc.path_cond, pick live[i] when live[i].path_cond holds:
    acc = ctx.merge_states(base, live[i].path_cond, live[i], acc);
  }
  *out = std::move(acc);
}

static void lower_inductive_for(VcgCtx &ctx, const Stmt *s, SsaState *st, std::vector<ReturnEdge> *rets,
                                const SsaState *tx_rollback, const SsaState *proc_entry,
                                int32_t lo64, int32_t hi64, uint32_t idx_w, bool idx_sgn,
                                const SymVal *for_each_view) {
  IrDag &dag = ctx.dag;
  // Constant small-trip unrolling inside observer helpers (`inline_depth > 0`):
  uint64_t clo = 0, chi = 0;
  if (ctx.inline_depth > 0 && s->invariants.count == 0 && dag.is_const(lo64, &clo) && dag.is_const(hi64, &chi)) {
    int64_t slo = (int64_t)clo, shi = (int64_t)chi;
    if (shi >= slo && (shi - slo) <= 8) {
      for (int64_t k = slo; k < shi && st->reachable; ++k) {
        SymVal kv; kv.kind = SymVal::Scalar; kv.type = s->type; kv.width = idx_w; kv.is_signed = idx_sgn;
        kv.node = dag.c_bv((uint64_t)k, idx_w);
        if (for_each_view) {
          st->locals[to_std(s->name)] = ctx.read_view_elem(*for_each_view, dag.c_bv((uint64_t)k, 64), st, s->loc);
          if (s->name2.count) st->locals[to_std(s->name2)] = kv;
        } else {
          st->locals[to_std(s->name)] = kv;
        }
        std::vector<SsaState> brks, cnts;
        lower_stmt_impl(ctx, s->then_, st, rets, &brks, &cnts, tx_rollback, proc_entry);
        if (!brks.empty()) { brks.push_back(*st); merge_state_list(ctx, *st, brks, st); break; }
        if (!cnts.empty()) { cnts.push_back(*st); merge_state_list(ctx, *st, cnts, st); }
      }
      return;
    }
  }
  if (ctx.inline_depth > 0) {
    ctx.mark_unsupported(s->loc, "unbounded loop inside unfolded helper (add #ensures contract on helper)");
    return;
  }

  // Inductive range cut over counter `k` in `[lo64 .. max(lo64, hi64)]` (encoded without `PV_ITE` so Omega sees linear bounds):
  int32_t le_lh = dag.mk_bin(idx_sgn ? PV_SLE : PV_ULE, 1, lo64, hi64);
  const std::string idx_var_name = for_each_view ? (s->name2.count ? to_std(s->name2) : "$idx") : to_std(s->name);

  auto bind_iter_vars = [&](SsaState &target_st, int32_t k64, bool bind_elem) {
    SymVal kv; kv.kind = SymVal::Scalar; kv.type = for_each_view ? T_INT : s->type;
    kv.width = for_each_view ? 64 : idx_w; kv.is_signed = for_each_view ? true : idx_sgn;
    kv.node = ctx.cast_bv(k64, 64, idx_sgn, kv.width);
    if (!for_each_view || s->name2.count) target_st.locals[idx_var_name] = kv;
    if (for_each_view && bind_elem)
      target_st.locals[to_std(s->name)] = ctx.read_view_elem(*for_each_view, k64, &target_st, s->loc);
  };

  bool inv_uses_elem = false;
  if (for_each_view) {
    for (const ContractClause &inv : s->invariants) {
      std::function<bool(const Expr *)> mentions = [&](const Expr *e) -> bool {
        if (!e) return false;
        if (e->kind == ExprKind::ident && str_eq(e->text, s->name)) return true;
        if (mentions(e->lhs) || mentions(e->rhs) || mentions(e->third)) return true;
        for (const Expr *a : e->args) if (mentions(a)) return true;
        return false;
      };
      if (mentions(inv.expr)) inv_uses_elem = true;
    }
  }

  // 1. Entry invariant check at `k = lo64`:
  if (s->invariants.count > 0 && st->reachable && !inv_uses_elem) {
    SsaState entry_s = *st;
    bind_iter_vars(entry_s, lo64, false);
    for (int32_t ci = 0; ci < s->invariants.count; ++ci) {
      SymVal ic = ctx.lower_expr(s->invariants[ci].expr, &entry_s, proc_entry, true);
      if (ic.kind == SymVal::Scalar && ic.width == 1)
        ctx.add_obl(entry_s, OblKind::loop_inv_entry, s->invariants[ci].loc, ic.node,
                    "loop #invariant(" + std::to_string(ci + 1) + ") on entry");
    }
  }

  // 2. Havoc modified locals & slice columns for arbitrary `k` in `[lo64 .. eff_hi]`:
  std::unordered_set<std::string> mod_locals;
  std::unordered_set<int32_t> mod_aids;
  collect_modified_places(s->then_, *st, &mod_locals, &mod_aids);
  SsaState inv_st = *st;
  for (const std::string &mn : mod_locals) {
    auto it = inv_st.locals.find(mn);
    if (it != inv_st.locals.end())
      it->second = ctx.fresh_sym_val(it->second.type, mn + "$iter", false, true, &inv_st, s->loc);
  }
  for (int32_t aid : mod_aids) {
    ProveArrMeta m = dag.arrs[(size_t)aid]; m.param_name += "$iter";
    int32_t naid = dag.alloc_arr(m);
    inv_st.arr_nodes[(size_t)aid] = dag.arr_node(naid);
  }
  int32_t k_vid = dag.alloc_var({idx_var_name + "$k", T_INT, 64, idx_sgn, false, false, false, -1, -1, true});
  int32_t k64 = dag.var_node(k_vid);
  inv_st.path_cond = dag.mk_and(inv_st.path_cond,
                     dag.mk_and(dag.mk_bin(idx_sgn ? PV_SLE : PV_ULE, 1, lo64, k64),
                     dag.mk_and(dag.mk_imp(le_lh, dag.mk_bin(idx_sgn ? PV_SLE : PV_ULE, 1, k64, hi64)),
                                dag.mk_imp(dag.mk_not(le_lh), dag.mk_bin(PV_EQ, 1, k64, lo64)))));

  if (!inv_uses_elem) {
    bind_iter_vars(inv_st, k64, false);
    for (const ContractClause &inv : s->invariants) {
      SymVal ic = ctx.lower_expr(inv.expr, &inv_st, proc_entry, true);
      if (ic.kind == SymVal::Scalar && ic.width == 1)
        inv_st.path_cond = dag.mk_and(inv_st.path_cond, ic.node);
    }
  }

  int32_t guard = dag.mk_bin(idx_sgn ? PV_SLT : PV_ULT, 1, k64, hi64);
  SsaState body_st = inv_st;
  body_st.path_cond = dag.mk_and(inv_st.path_cond, guard);
  body_st.reachable = (body_st.path_cond != dag.n_false);
  bind_iter_vars(body_st, k64, true);
  if (inv_uses_elem) {
    for (int32_t ci = 0; ci < s->invariants.count; ++ci) {
      SymVal ic = ctx.lower_expr(s->invariants[ci].expr, &body_st, proc_entry, true);
      if (ic.kind == SymVal::Scalar && ic.width == 1)
        ctx.add_obl(body_st, OblKind::loop_inv_entry, s->invariants[ci].loc, ic.node,
                    "for-each element #invariant(" + std::to_string(ci + 1) + ")");
    }
  }

  std::vector<SsaState> brks, cnts;
  lower_stmt_impl(ctx, s->then_, &body_st, rets, &brks, &cnts, tx_rollback, proc_entry);
  if (body_st.reachable) cnts.push_back(body_st);

  int32_t k_next = dag.mk_bin(PV_BV_ADD, 64, k64, dag.c_bv(1, 64));
  if (s->invariants.count > 0 && !inv_uses_elem) {
    for (SsaState bk : cnts) {
      if (!bk.reachable) continue;
      bind_iter_vars(bk, k_next, false);
      for (int32_t ci = 0; ci < s->invariants.count; ++ci) {
        SymVal ic = ctx.lower_expr(s->invariants[ci].expr, &bk, proc_entry, true);
        if (ic.kind == SymVal::Scalar && ic.width == 1)
          ctx.add_obl(bk, OblKind::loop_inv_pres, s->invariants[ci].loc, ic.node,
                      "loop #invariant(" + std::to_string(ci + 1) + ") preservation");
      }
    }
  }

  SsaState exit_st = inv_st;
  int32_t exit_eq = dag.mk_and(dag.mk_imp(le_lh, dag.mk_bin(PV_EQ, 1, k64, hi64)),
                               dag.mk_imp(dag.mk_not(le_lh), dag.mk_bin(PV_EQ, 1, k64, lo64)));
  exit_st.path_cond = dag.mk_and(inv_st.path_cond, exit_eq);
  exit_st.reachable = (exit_st.path_cond != dag.n_false);
  brks.push_back(exit_st);
  merge_state_list(ctx, *st, brks, st);
  st->locals.erase(to_std(s->name));
  if (s->name2.count) st->locals.erase(to_std(s->name2));
}

#endif  // !COAX_BOOTSTRAP_IMPORTER

}  // namespace coax::prove_detail

namespace coax::prove_detail {

#ifndef COAX_BOOTSTRAP_IMPORTER

void lower_stmt_impl(VcgCtx &ctx, const Stmt *s, SsaState *st, std::vector<ReturnEdge> *rets,
                     std::vector<SsaState> *breaks, std::vector<SsaState> *conts,
                     const SsaState *tx_rollback, const SsaState *proc_entry) {
  if (!s || !st || !st->reachable || ctx.unsupported) return;
  IrDag &dag = ctx.dag;

  switch (s->kind) {
    case StmtKind::block: {
      std::unordered_set<std::string> outer_names;
      for (const auto &kv : st->locals) outer_names.insert(kv.first);
      for (const Stmt *ch : s->body) {
        if (!st->reachable || ctx.unsupported) break;
        lower_stmt_impl(ctx, ch, st, rets, breaks, conts, tx_rollback, proc_entry);
      }
      for (auto it = st->locals.begin(); it != st->locals.end();) {
        if (!outer_names.count(it->first)) it = st->locals.erase(it);
        else ++it;
      }
      return;
    }
    case StmtKind::expr: {
      (void)ctx.lower_expr(s->expr, st, proc_entry, true, rets, tx_rollback);
      return;
    }
    case StmtKind::var: {
      SymVal v;
      if (s->uninit) v = ctx.fresh_sym_val(s->type, to_std(s->name) + "$uninit", false, true, st, s->loc);
      else if (s->expr) v = ctx.lower_expr(s->expr, st, proc_entry, true, rets, tx_rollback);
      else {
        v = ctx.default_sym_val(s->type, st, s->loc);
        if (ctx.inline_depth == 0) ctx.check_struct_invariants(v, st, s->loc, "default init of '" + to_std(s->name) + "'");
      }
      if (st->reachable) st->locals[to_std(s->name)] = std::move(v);
      return;
    }
    case StmtKind::assign: {
      SymVal rhs = ctx.lower_expr(s->expr, st, proc_entry, true, rets, tx_rollback);
      if (!st->reachable) return;
      if (s->op == Tok::equal) {
        write_lvalue_place(ctx, s->target, rhs, st, true, rets, tx_rollback);
      } else {
        SymVal cur = ctx.lower_expr(s->target, st, proc_entry, true, rets, tx_rollback);
        if (!st->reachable) return;
        Tok bop = s->op == Tok::plus_equal ? Tok::plus : s->op == Tok::minus_equal ? Tok::minus
                : s->op == Tok::star_equal ? Tok::star : s->op == Tok::slash_equal ? Tok::slash
                : s->op == Tok::percent_equal ? Tok::percent : s->op == Tok::amp_equal ? Tok::amp
                : s->op == Tok::pipe_equal ? Tok::pipe : s->op == Tok::caret_equal ? Tok::caret
                : s->op == Tok::shl_equal ? Tok::shl : Tok::shr;
        SymVal nv = eval_int_binop(ctx, bop, cur, rhs, s->target->type, st, s->loc, ctx.inline_depth == 0);
        write_lvalue_place(ctx, s->target, nv, st, false, rets, tx_rollback);
      }
      return;
    }
    case StmtKind::assert_: {
      SymVal c = ctx.lower_expr(s->expr, st, proc_entry, true, rets, tx_rollback);
      if (c.kind == SymVal::Scalar && c.width == 1) {
        ctx.add_obl(*st, OblKind::assert_stmt, s->loc, c.node, "#assert statement");
        st->path_cond = dag.mk_and(st->path_cond, c.node);
        if (st->path_cond == dag.n_false) st->reachable = false;
      }
      return;
    }
    case StmtKind::ret: {
      SymVal rv = s->expr ? ctx.lower_expr(s->expr, st, proc_entry, true, rets, tx_rollback)
                          : ctx.default_sym_val(&T_VOID, st, s->loc);
      if (!st->reachable) return;
      SsaState post = *st;
      if (tx_rollback && (rv.kind == SymVal::Result || rv.kind == SymVal::Optional)) {
        int32_t is_abort = dag.mk_not(rv.node);
        post = ctx.merge_states(*tx_rollback, is_abort, *tx_rollback, *st);
        post.path_cond = st->path_cond;
        post.reachable = true;
      }
      if (rets) rets->push_back({st->path_cond, rv, std::move(post)});
      st->reachable = false;
      st->path_cond = dag.n_false;
      return;
    }
    case StmtKind::break_: {
      if (breaks) breaks->push_back(*st);
      st->reachable = false; st->path_cond = dag.n_false;
      return;
    }
    case StmtKind::continue_: {
      if (conts) conts->push_back(*st);
      st->reachable = false; st->path_cond = dag.n_false;
      return;
    }
    case StmtKind::if_: {
      SymVal c = ctx.lower_expr(s->expr, st, proc_entry, true, rets, tx_rollback);
      if (!st->reachable || c.kind != SymVal::Scalar || c.width != 1) return;
      SsaState base = *st;
      SsaState ts = base, es = base;
      ts.path_cond = dag.mk_and(base.path_cond, c.node);
      ts.reachable = (ts.path_cond != dag.n_false);
      es.path_cond = dag.mk_and(base.path_cond, dag.mk_not(c.node));
      es.reachable = (es.path_cond != dag.n_false);
      if (ts.reachable) lower_stmt_impl(ctx, s->then_, &ts, rets, breaks, conts, tx_rollback, proc_entry);
      if (es.reachable && s->else_) lower_stmt_impl(ctx, s->else_, &es, rets, breaks, conts, tx_rollback, proc_entry);
      *st = ctx.merge_states(base, c.node, ts, es);
      return;
    }
    case StmtKind::switch_: {
      SymVal sv = ctx.lower_expr(s->expr, st, proc_entry, true, rets, tx_rollback);
      if (!st->reachable) return;
      SsaState base = *st;
      std::vector<SsaState> arm_outs;
      int32_t rem_cond = base.path_cond;
      for (const SwitchCase *arm : s->cases) {
        if (!arm) continue;
        int32_t match_c = dag.n_false;
        SymVal bound_v;
        bool has_bind = (arm->binding != nullptr);
        if (sv.kind == SymVal::Optional) {
          match_c = (arm->tag_value == 1) ? sv.node : dag.mk_not(sv.node);
          if (has_bind && !sv.fields.empty()) bound_v = sv.fields[0];
        } else if (sv.kind == SymVal::Result) {
          match_c = (arm->tag_value == 0) ? sv.node : dag.mk_not(sv.node);
          if (has_bind && sv.fields.size() >= 2) bound_v = sv.fields[arm->tag_value == 0 ? 0 : 1];
        } else if (sv.kind == SymVal::Scalar) {
          match_c = dag.mk_bin(PV_EQ, 1, sv.node, dag.c_bv(arm->tag_value, sv.width));
        } else {
          ctx.mark_unsupported(s->loc, "switch over unsupported type in #prove");
          return;
        }
        SsaState as = base;
        as.path_cond = dag.mk_and(rem_cond, match_c);
        as.reachable = (as.path_cond != dag.n_false);
        rem_cond = dag.mk_and(rem_cond, dag.mk_not(match_c));
        if (as.reachable) {
          std::string bname;
          if (has_bind) { bname = to_std(arm->binding->name); as.locals[bname] = bound_v; }
          lower_stmt_impl(ctx, arm->body, &as, rets, breaks, conts, tx_rollback, proc_entry);
          if (has_bind) as.locals.erase(bname);
          if (as.reachable) arm_outs.push_back(std::move(as));
        }
      }
      merge_state_list(ctx, base, arm_outs, st);
      return;
    }
    case StmtKind::transaction_: {
      SsaState saved_tx = *st;
      lower_stmt_impl(ctx, s->then_, st, rets, breaks, conts, tx_rollback ? tx_rollback : &saved_tx, proc_entry);
      return;
    }
    case StmtKind::for_range: {
      if (try_reduce_observer_sum_loop(ctx, s, st)) return;
      SymVal lo_v = ctx.lower_expr(s->expr, st, proc_entry, true, rets, tx_rollback);
      SymVal hi_v = ctx.lower_expr(s->expr2, st, proc_entry, true, rets, tx_rollback);
      if (!st->reachable || lo_v.kind != SymVal::Scalar || hi_v.kind != SymVal::Scalar) return;
      uint32_t iw = 64; bool isgn = true;
      (void)VcgCtx::scalar_type_info(s->type, &iw, &isgn);
      int32_t lo64 = ctx.cast_bv(lo_v.node, lo_v.width, lo_v.is_signed, 64);
      int32_t hi64 = ctx.cast_bv(hi_v.node, hi_v.width, hi_v.is_signed, 64);
      lower_inductive_for(ctx, s, st, rets, tx_rollback, proc_entry, lo64, hi64, iw, isgn, nullptr);
      return;
    }
    case StmtKind::for_each: {
      SymVal cv = ctx.lower_expr(s->expr, st, proc_entry, true, rets, tx_rollback);
      if (!st->reachable || cv.kind != SymVal::View) {
        if (st->reachable) ctx.mark_unsupported(s->loc, "unsupported for-each collection in #prove");
        return;
      }
      lower_inductive_for(ctx, s, st, rets, tx_rollback, proc_entry, dag.c_bv(0, 64), cv.count_node, 64, true, &cv);
      return;
    }
    case StmtKind::while_: {
      if (ctx.inline_depth > 0) {
        ctx.mark_unsupported(s->loc, "while loop inside unfolded helper (add #ensures contract on helper)");
        return;
      }
      for (int32_t ci = 0; ci < s->invariants.count && st->reachable; ++ci) {
        SymVal ic = ctx.lower_expr(s->invariants[ci].expr, st, proc_entry, true);
        if (ic.kind == SymVal::Scalar && ic.width == 1)
          ctx.add_obl(*st, OblKind::loop_inv_entry, s->invariants[ci].loc, ic.node,
                      "loop #invariant(" + std::to_string(ci + 1) + ") on entry");
      }
      std::unordered_set<std::string> mod_locals;
      std::unordered_set<int32_t> mod_aids;
      collect_modified_places(s->then_, *st, &mod_locals, &mod_aids);
      SsaState inv_st = *st;
      for (const std::string &mn : mod_locals) {
        auto it = inv_st.locals.find(mn);
        if (it != inv_st.locals.end())
          it->second = ctx.fresh_sym_val(it->second.type, mn + "$iter", false, true, &inv_st, s->loc);
      }
      for (int32_t aid : mod_aids) {
        ProveArrMeta m = dag.arrs[(size_t)aid]; m.param_name += "$iter";
        int32_t naid = dag.alloc_arr(m);
        inv_st.arr_nodes[(size_t)aid] = dag.arr_node(naid);
      }
      for (const ContractClause &inv : s->invariants) {
        SymVal ic = ctx.lower_expr(inv.expr, &inv_st, proc_entry, true);
        if (ic.kind == SymVal::Scalar && ic.width == 1)
          inv_st.path_cond = dag.mk_and(inv_st.path_cond, ic.node);
      }
      SymVal g = ctx.lower_expr(s->expr, &inv_st, proc_entry, true);
      if (g.kind != SymVal::Scalar || g.width != 1) return;

      SsaState body_st = inv_st;
      body_st.path_cond = dag.mk_and(inv_st.path_cond, g.node);
      body_st.reachable = (body_st.path_cond != dag.n_false);
      std::vector<SymVal> m_entry;
      if (s->decreases.count > 0 && body_st.reachable) {
        for (const Expr *d : s->decreases) {
          SymVal dv = ctx.lower_expr(d, &body_st, proc_entry, true);
          if (dv.kind == SymVal::Scalar && dv.is_signed)
            ctx.add_obl(body_st, OblKind::decreases_nonneg, s->decreases_loc.line ? s->decreases_loc : s->loc,
                        dag.mk_bin(PV_SLE, 1, dag.c_bv(0, dv.width), dv.node), "while #decreases non-negativity");
          m_entry.push_back(dv);
        }
      }

      std::vector<SsaState> brks, cnts;
      if (body_st.reachable) lower_stmt_impl(ctx, s->then_, &body_st, rets, &brks, &cnts, tx_rollback, proc_entry);
      if (body_st.reachable) cnts.push_back(body_st);

      for (SsaState &bk : cnts) {
        if (!bk.reachable) continue;
        for (int32_t ci = 0; ci < s->invariants.count; ++ci) {
          SymVal ic = ctx.lower_expr(s->invariants[ci].expr, &bk, proc_entry, true);
          if (ic.kind == SymVal::Scalar && ic.width == 1)
            ctx.add_obl(bk, OblKind::loop_inv_pres, s->invariants[ci].loc, ic.node,
                        "loop #invariant(" + std::to_string(ci + 1) + ") preservation");
        }
        if (!m_entry.empty()) {
          std::vector<SymVal> m_next;
          for (const Expr *d : s->decreases) m_next.push_back(ctx.lower_expr(d, &bk, proc_entry, true));
          check_lex_decreases_ir(ctx, bk, m_entry, m_next, s->decreases_loc.line ? s->decreases_loc : s->loc, "while loop iteration");
        }
      }

      SsaState exit_st = inv_st;
      exit_st.path_cond = dag.mk_and(inv_st.path_cond, dag.mk_not(g.node));
      exit_st.reachable = (exit_st.path_cond != dag.n_false);
      brks.push_back(exit_st);
      merge_state_list(ctx, *st, brks, st);
      return;
    }
    case StmtKind::defer:
    case StmtKind::lease_:
    case StmtKind::parallel_for:
      ctx.mark_unsupported(s->loc, std::string(s->kind == StmtKind::defer ? "'defer'" : s->kind == StmtKind::lease_ ? "'#lease'" : "'parallel_for'") + " outside #prove fragment");
      return;
  }
}

#endif  // !COAX_BOOTSTRAP_IMPORTER

}  // namespace coax::prove_detail
