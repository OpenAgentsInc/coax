// Built-in intrinsics, modular/observer calls, lvalue updates, and non-loop statement SSA.

namespace coax::prove_detail {

#ifndef COAX_BOOTSTRAP_IMPORTER

static bool check_lex_decreases_ir(VcgCtx &ctx, const SsaState &st, const std::vector<SymVal> &m_old,
                                   const std::vector<SymVal> &m_new, Loc loc, const std::string &what) {
  IrDag &dag = ctx.dag;
  if (m_old.empty() || m_old.size() != m_new.size()) return false;
  for (size_t k = 0; k < m_new.size(); ++k) {
    if (m_new[k].kind != SymVal::Scalar) return false;
    int32_t nonneg = m_new[k].is_signed ? dag.mk_bin(PV_SLE, 1, dag.c_bv(0, m_new[k].width), m_new[k].node) : dag.n_true;
    ctx.add_obl(st, OblKind::decreases_nonneg, loc, nonneg, "#decreases non-negativity on " + what);
  }
  int32_t eq_prefix = dag.n_true;
  int32_t lex_lt = dag.n_false;
  for (size_t k = 0; k < m_old.size(); ++k) {
    uint32_t w = std::max(m_old[k].width, m_new[k].width);
    bool sgn = m_old[k].is_signed || m_new[k].is_signed;
    int32_t a = ctx.cast_bv(m_old[k].node, m_old[k].width, m_old[k].is_signed, w);
    int32_t b = ctx.cast_bv(m_new[k].node, m_new[k].width, m_new[k].is_signed, w);
    int32_t lt_k = dag.mk_bin(sgn ? PV_SLT : PV_ULT, 1, b, a);
    lex_lt = dag.mk_or(lex_lt, dag.mk_and(eq_prefix, lt_k));
    eq_prefix = dag.mk_and(eq_prefix, dag.mk_bin(PV_EQ, 1, a, b));
  }
  ctx.add_obl(st, OblKind::decreases_step, loc, lex_lt, "#decreases strict decrease on " + what);
  return true;
}

SymVal lower_call_and_lit(VcgCtx &ctx, const Expr *e, SsaState *st, const SsaState *old_state,
                          bool check_traps, std::vector<ReturnEdge> *try_rets, const SsaState *tx_rollback) {
  IrDag &dag = ctx.dag;
  Type et = VcgCtx::phys_type(e->type);
  const bool emit_traps = check_traps && ctx.inline_depth == 0 && st->reachable;

  if (e->kind == ExprKind::array_lit) {
    SymVal arr = ctx.fresh_sym_val(et, "arr_lit", false, true, st, e->loc);
    for (int32_t i = 0; i < e->args.count; ++i) {
      SymVal el = ctx.lower_expr(e->args[i], st, old_state, check_traps, try_rets, tx_rollback);
      ctx.write_view_elem(arr, dag.c_bv((uint64_t)i, 64), el, st, e->loc);
    }
    return arr;
  }

  if (e->kind != ExprKind::call) {
    ctx.mark_unsupported(e->loc, "expression construct outside #prove decidable fragment");
    return SymVal{};
  }

  // 1. ByteIntrinsics (`is_ok`, `is_err`, `add_wrap`, `add_checked`, `add_sat`, `rotl`, `rotr`, `value_barrier`):
  if (e->byte_intrinsic != ByteIntrinsic::none) {
    std::vector<SymVal> args;
    for (const Expr *ae : e->args) args.push_back(ctx.lower_expr(ae, st, old_state, check_traps, try_rets, tx_rollback));
    const auto bi = e->byte_intrinsic;
    if ((bi == ByteIntrinsic::is_ok || bi == ByteIntrinsic::is_err) && args.size() == 1 && args[0].kind == SymVal::Result) {
      SymVal out; out.kind = SymVal::Scalar; out.type = &T_BOOL; out.width = 1;
      out.node = (bi == ByteIntrinsic::is_ok) ? args[0].node : dag.mk_not(args[0].node);
      return out;
    }
    if (bi == ByteIntrinsic::value_barrier && args.size() == 1) return args[0];
    if (args.size() == 2 && args[0].kind == SymVal::Scalar && args[1].kind == SymVal::Scalar) {
      uint32_t w = args[0].width; bool sgn = args[0].is_signed;
      int32_t a = args[0].node, b = ctx.cast_bv(args[1].node, args[1].width, args[1].is_signed, w);
      if (bi == ByteIntrinsic::add_wrap || bi == ByteIntrinsic::sub_wrap || bi == ByteIntrinsic::mul_wrap) {
        uint32_t op = bi == ByteIntrinsic::add_wrap ? PV_BV_ADD : bi == ByteIntrinsic::sub_wrap ? PV_BV_SUB : PV_BV_MUL;
        SymVal out = args[0]; out.node = dag.mk_bin(op, w, a, b); return out;
      }
      if (bi == ByteIntrinsic::add_checked || bi == ByteIntrinsic::sub_checked || bi == ByteIntrinsic::mul_checked) {
        uint32_t op = bi == ByteIntrinsic::add_checked ? PV_BV_ADD : bi == ByteIntrinsic::sub_checked ? PV_BV_SUB : PV_BV_MUL;
        uint32_t ov = bi == ByteIntrinsic::add_checked ? (sgn ? PV_ADD_OVF_S : PV_ADD_OVF_U)
                    : bi == ByteIntrinsic::sub_checked ? (sgn ? PV_SUB_OVF_S : PV_SUB_OVF_U)
                                                       : (sgn ? PV_MUL_OVF_S : PV_MUL_OVF_U);
        SymVal inner = args[0]; inner.node = dag.mk_bin(op, w, a, b);
        SymVal opt; opt.kind = SymVal::Optional; opt.type = et;
        opt.node = dag.mk_not(dag.mk_bin(ov, 1, a, b));
        opt.fields.push_back(inner);
        return opt;
      }
      if (bi == ByteIntrinsic::rotl || bi == ByteIntrinsic::rotr) {
        int32_t sh = dag.mk_bin(PV_BV_AND, w, b, dag.c_bv(w - 1, w));
        int32_t inv = dag.mk_bin(PV_BV_AND, w, dag.mk_bin(PV_BV_SUB, w, dag.c_bv(w, w), sh), dag.c_bv(w - 1, w));
        int32_t l = dag.mk_bin(bi == ByteIntrinsic::rotl ? PV_BV_SHL : PV_BV_LSHR, w, a, sh);
        int32_t r = dag.mk_bin(bi == ByteIntrinsic::rotl ? PV_BV_LSHR : PV_BV_SHL, w, a, inv);
        SymVal out = args[0]; out.node = dag.mk_bin(PV_BV_OR, w, l, r); return out;
      }
    }
    ctx.mark_unsupported(e->loc, "intrinsic '" + to_std(e->text) + "' outside #prove fragment");
    return SymVal{};
  }

  // Built-in `size_of` / `align_of` (already folded or type-known):
  if (!e->proc) {
    if (str_eq(e->text, "size_of") && e->args.count == 1 && e->args[0]->type) {
      SymVal out; out.kind = SymVal::Scalar; out.type = T_INT; out.width = 64; out.is_signed = true;
      out.node = dag.c_bv((uint64_t)e->args[0]->type->size, 64);
      return out;
    }
    ctx.mark_unsupported(e->loc, "builtin/intrinsic '" + to_std(e->text) + "' outside #prove fragment");
    return SymVal{};
  }

  const ProcDecl *callee = e->proc;
  std::vector<SymVal> arg_vals;
  for (const Expr *ae : e->args) {
    SymVal av = ctx.lower_expr(ae, st, old_state, check_traps, try_rets, tx_rollback);
    if (emit_traps) ctx.check_struct_invariants(av, st, e->loc, "call to '" + to_std(callee->name) + "'");
    arg_vals.push_back(std::move(av));
  }

  // Recursive `#decreases` check if in same SCC:
  if (emit_traps && ctx.root_proc && ctx.root_proc->decreases.count > 0 && ctx.file && ctx.file->trap_elide) {
    bool same_scc = (callee == ctx.root_proc);
    if (!same_scc) {
      auto ia = ctx.file->trap_elide->scc_rep.find(ctx.root_proc);
      auto ib = ctx.file->trap_elide->scc_rep.find(callee);
      same_scc = (ia != ctx.file->trap_elide->scc_rep.end() && ib != ctx.file->trap_elide->scc_rep.end() && ia->second == ib->second);
    }
    if (same_scc && callee->decreases.count == ctx.root_proc->decreases.count && old_state) {
      SsaState entry_s = *old_state;
      SsaState call_s = *st;
      for (int32_t pi = 0; pi < callee->params.count && (size_t)pi < arg_vals.size(); ++pi)
        call_s.locals[to_std(callee->params[pi].name)] = arg_vals[(size_t)pi];
      std::vector<SymVal> m_old, m_new;
      int saved = ctx.inline_depth; ctx.inline_depth++;
      for (const Expr *d : ctx.root_proc->decreases) m_old.push_back(ctx.lower_expr(d, &entry_s, nullptr, false));
      for (const Expr *d : callee->decreases) m_new.push_back(ctx.lower_expr(d, &call_s, nullptr, false));
      ctx.inline_depth = saved;
      check_lex_decreases_ir(ctx, *st, m_old, m_new, e->loc, "recursive call to '" + to_std(callee->name) + "'");
    }
  }

  // Unfold small pure/read-only observer helpers that have no `#ensures` contract (bounded depth <= 4):
  const bool has_ensures = [&] {
    for (const ContractClause &c : callee->contracts) if (c.ensures) return true;
    return false;
  }();
  if (!has_ensures && !callee->foreign && callee->body && !proc_may_write(callee) && ctx.inline_depth < 4) {
    SsaState sub = *st;
    sub.locals.clear();
    for (int32_t pi = 0; pi < callee->params.count && (size_t)pi < arg_vals.size(); ++pi)
      sub.locals[to_std(callee->params[pi].name)] = arg_vals[(size_t)pi];
    // Check `callee`'s `#requires` against caller `st->path_cond`, then unfold `callee->body` from clean `sub.path_cond = n_true`
    // so `rets[ri].cond` only captures callee-local branch conditions (not the entire caller path condition)!
    if (emit_traps) {
      int saved = ctx.inline_depth; ctx.inline_depth++;
      for (int32_t ci = 0; ci < callee->contracts.count; ++ci) {
        if (callee->contracts[ci].ensures) continue;
        SymVal rc = ctx.lower_expr(callee->contracts[ci].expr, &sub, nullptr, false);
        if (rc.kind == SymVal::Scalar && rc.width == 1)
          ctx.add_obl(*st, OblKind::callee_requires, e->loc, rc.node,
                      "callee #requires(" + std::to_string(ci + 1) + ") on '" + to_std(callee->name) + "'");
      }
      ctx.inline_depth = saved;
    }
    sub.path_cond = dag.n_true;
    sub.reachable = true;
    std::vector<ReturnEdge> rets;
    ctx.inline_depth++;
    ctx.lower_stmt(callee->body, &sub, &rets, nullptr, nullptr, nullptr);
    ctx.inline_depth--;
    if (rets.empty()) return ctx.default_sym_val(callee->ret, st, e->loc);
    SymVal acc = rets.back().val;
    for (size_t ri = rets.size() - 1; ri-- > 0;)
      acc = ctx.ite_sym(rets[ri].cond, rets[ri].val, acc);
    return acc;
  }

  // Modular Call Rule: prove `#requires`, havoc writable slices, assume `#ensures`!
  SsaState req_st = *st;
  req_st.locals.clear();
  for (int32_t pi = 0; pi < callee->params.count && (size_t)pi < arg_vals.size(); ++pi)
    req_st.locals[to_std(callee->params[pi].name)] = arg_vals[(size_t)pi];
  if (emit_traps) {
    int saved = ctx.inline_depth; ctx.inline_depth++;
    for (int32_t ci = 0; ci < callee->contracts.count; ++ci) {
      if (callee->contracts[ci].ensures) continue;
      SymVal rc = ctx.lower_expr(callee->contracts[ci].expr, &req_st, nullptr, false);
      if (rc.kind == SymVal::Scalar && rc.width == 1)
        ctx.add_obl(*st, OblKind::callee_requires, e->loc, rc.node,
                    "callee #requires(" + std::to_string(ci + 1) + ") on '" + to_std(callee->name) + "'");
    }
    ctx.inline_depth = saved;
  }

  SsaState pre_call = req_st;
  if (proc_may_write(callee)) {
    for (int32_t pi = 0; pi < callee->params.count && (size_t)pi < arg_vals.size(); ++pi) {
      Type pt = VcgCtx::phys_type(callee->params[pi].type);
      if (pt && pt->kind == TypeKind::view && pt->length == 0 && arg_vals[(size_t)pi].kind == SymVal::View) {
        const SymVal &vw = arg_vals[(size_t)pi];
        uint64_t c_len = 0;
        if (dag.is_const(vw.count_node, &c_len) && c_len <= 4) {
          for (uint64_t k = 0; k < c_len; ++k) {
            SymVal hv = ctx.fresh_sym_val(pt->elem, "havoc_" + to_std(callee->name), false, true, st, e->loc);
            ctx.write_view_elem(vw, dag.c_bv(k, 64), hv, st, e->loc);
          }
        } else {
          for (int32_t aid : vw.base_aids) {
            ProveArrMeta m = dag.arrs[(size_t)aid];
            m.param_name += "$post";
            int32_t naid = dag.alloc_arr(m);
            st->arr_nodes[(size_t)aid] = dag.arr_node(naid);
          }
        }
      }
    }
  }

  // Pure uninterpreted scalar call fallback when callee has no contracts:
  uint32_t rw = 0; bool rsgn = false;
  if (!has_ensures && !proc_may_write(callee) && arg_vals.size() <= 3 && VcgCtx::scalar_type_info(callee->ret, &rw, &rsgn)) {
    bool all_sc = true;
    std::vector<int32_t> uargs;
    for (const auto &av : arg_vals) {
      if (av.kind != SymVal::Scalar) { all_sc = false; break; }
      uargs.push_back(av.node);
    }
    if (all_sc) {
      uint32_t ufid = ctx.proc_uf_ids[callee];
      if (!ufid) ufid = ctx.proc_uf_ids[callee] = ctx.next_uf_id++;
      SymVal out; out.kind = SymVal::Scalar; out.type = et; out.width = rw; out.is_signed = rsgn;
      out.node = dag.mk_uf(ufid, rw, uargs);
      st->path_cond = dag.mk_and(st->path_cond, ctx.enum_domain_constraint(callee->ret, out.node));
      return out;
    }
  }

  SymVal ret_v = ctx.fresh_sym_val(callee->ret, "ret_" + to_std(callee->name), false, true, st, e->loc);
  SsaState ens_st = *st;
  ens_st.locals = req_st.locals;
  if (callee->ret != &T_VOID) ens_st.locals["result"] = ret_v;
  int saved = ctx.inline_depth; ctx.inline_depth++;
  for (const ContractClause &c : callee->contracts) {
    if (!c.ensures) continue;
    SymVal ec = ctx.lower_expr(c.expr, &ens_st, &pre_call, false);
    if (ec.kind == SymVal::Scalar && ec.width == 1)
      st->path_cond = dag.mk_and(st->path_cond, ec.node);
  }
  ctx.inline_depth = saved;
  return ret_v;
}

#endif  // !COAX_BOOTSTRAP_IMPORTER

}  // namespace coax::prove_detail

namespace coax::prove_detail {

#ifndef COAX_BOOTSTRAP_IMPORTER

static void collect_modified_places(const Stmt *s, const SsaState &st,
                                    std::unordered_set<std::string> *mod_locals,
                                    std::unordered_set<int32_t> *mod_aids) {
  if (!s) return;
  auto mark_target = [&](const Expr *t) {
    const Expr *root = t;
    bool has_index = false;
    while (root && (root->kind == ExprKind::field || root->kind == ExprKind::index)) {
      if (root->kind == ExprKind::index) has_index = true;
      root = root->lhs;
    }
    if (root && root->kind == ExprKind::ident && !root->constant) {
      std::string rname = to_std(root->text);
      auto it = st.locals.find(rname);
      if (it != st.locals.end() && it->second.kind == SymVal::View && has_index) {
        for (int32_t aid : it->second.base_aids) mod_aids->insert(aid);
      } else {
        mod_locals->insert(rname);
      }
    }
  };
  std::function<void(const Expr *)> scan_calls = [&](const Expr *e) {
    if (!e) return;
    if (e->kind == ExprKind::call && e->proc && proc_may_write(e->proc)) {
      for (int32_t pi = 0; pi < e->proc->params.count && pi < e->args.count; ++pi) {
        Type pt = VcgCtx::phys_type(e->proc->params[pi].type);
        if (pt && pt->kind == TypeKind::view && pt->length == 0) {
          const Expr *ae = e->args[pi];
          while (ae && ae->kind == ExprKind::slice) ae = ae->lhs;
          if (ae && ae->kind == ExprKind::ident) {
            auto it = st.locals.find(to_std(ae->text));
            if (it != st.locals.end() && it->second.kind == SymVal::View)
              for (int32_t aid : it->second.base_aids) mod_aids->insert(aid);
          }
        }
      }
    }
    scan_calls(e->lhs); scan_calls(e->rhs); scan_calls(e->third);
    for (const Expr *a : e->args) scan_calls(a);
    for (const FieldInit &fi : e->fields) scan_calls(fi.value);
  };
  if (s->kind == StmtKind::assign) mark_target(s->target);
  scan_calls(s->expr); scan_calls(s->expr2); scan_calls(s->target);
  for (const Stmt *ch : s->body) collect_modified_places(ch, st, mod_locals, mod_aids);
  for (const SwitchCase *arm : s->cases) if (arm) collect_modified_places(arm->body, st, mod_locals, mod_aids);
  collect_modified_places(s->then_, st, mod_locals, mod_aids);
  collect_modified_places(s->else_, st, mod_locals, mod_aids);
}

// Try to recognize observer slice-sum reduction `for i: 0..<V.count { acc += V[i].field; }`:
static bool try_reduce_observer_sum_loop(VcgCtx &ctx, const Stmt *s, SsaState *st) {
  if (ctx.inline_depth == 0 || s->kind != StmtKind::for_range || s->invariants.count > 0 || !s->then_) return false;
  if (!s->expr || s->expr->kind != ExprKind::int_lit || s->expr->int_value != 0) return false;
  if (!s->expr2 || s->expr2->kind != ExprKind::field || !str_eq(s->expr2->text, "count") ||
      !s->expr2->lhs || s->expr2->lhs->kind != ExprKind::ident)
    return false;
  auto vit = st->locals.find(to_std(s->expr2->lhs->text));
  if (vit == st->locals.end() || vit->second.kind != SymVal::View) return false;
  const SymVal &vw = vit->second;
  const Stmt *body = s->then_;
  Slice<Stmt *> stmts = (body->kind == StmtKind::block) ? body->body : Slice<Stmt *>{const_cast<Stmt **>(&body), 1};
  if (stmts.count == 0) return false;

  struct SumAcc { std::string acc_name; size_t leaf_col_idx; };
  std::vector<SumAcc> accs;
  std::unordered_set<std::string> seen_accs;
  for (const Stmt *st_item : stmts) {
    if (!st_item || st_item->kind != StmtKind::assign || st_item->op != Tok::plus_equal) return false;
    if (!st_item->target || st_item->target->kind != ExprKind::ident) return false;
    std::string aname = to_std(st_item->target->text);
    auto ait = st->locals.find(aname);
    if (ait == st->locals.end() || ait->second.kind != SymVal::Scalar || ait->second.width != 64) return false;
    if (!seen_accs.insert(aname).second) return false;

    // Match `V[i]` or `V[i].field...`:
    std::vector<int32_t> fpath;
    const Expr *cur = st_item->expr;
    while (cur && cur->kind == ExprKind::field && cur->field_index >= 0) {
      fpath.push_back(cur->field_index);
      cur = cur->lhs;
    }
    if (!cur || cur->kind != ExprKind::index || !cur->lhs || cur->lhs->kind != ExprKind::ident ||
        !str_eq(cur->lhs->text, s->expr2->lhs->text) || !cur->rhs || cur->rhs->kind != ExprKind::ident ||
        !str_eq(cur->rhs->text, s->name))
      return false;
    std::reverse(fpath.begin(), fpath.end());
    // Compute flattened leaf column index for fpath:
    Type vt = VcgCtx::phys_type(vw.type);
    Type cur_t = (vt->kind == TypeKind::string_) ? &T_U8 : vt->elem;
    size_t col_offset = 0;
    for (int32_t fi : fpath) {
      cur_t = VcgCtx::phys_type(cur_t);
      if (!cur_t || cur_t->kind != TypeKind::struct_ || !cur_t->struct_decl || fi >= cur_t->struct_decl->fields.count)
        return false;
      for (int32_t prev_f = 0; prev_f < fi; ++prev_f) {
        std::vector<LeafCol> sub_cols;
        if (!ctx.collect_leaf_cols(cur_t->struct_decl->fields[prev_f].type, "", &sub_cols, s->loc)) return false;
        col_offset += sub_cols.size();
      }
      cur_t = cur_t->struct_decl->fields[fi].type;
    }
    uint32_t lw = 0; bool lsgn = false;
    if (!VcgCtx::scalar_type_info(cur_t, &lw, &lsgn) || col_offset >= vw.base_aids.size()) return false;
    accs.push_back({aname, col_offset});
  }

  for (const auto &ac : accs) {
    int32_t aid = vw.base_aids[ac.leaf_col_idx];
    int32_t cur_arr = ((size_t)aid < st->arr_nodes.size() && st->arr_nodes[(size_t)aid] >= 0)
                          ? st->arr_nodes[(size_t)aid]
                          : ctx.dag.arr_node(aid);
    int32_t s_node = ctx.eval_slice_col_sum(cur_arr, aid, vw.offset_node, vw.count_node);
    SymVal &dst = st->locals[ac.acc_name];
    dst.node = ctx.dag.mk_bin(PV_BV_ADD, 64, dst.node, s_node);
  }
  return true;
}

static void write_lvalue_place(VcgCtx &ctx, const Expr *target, const SymVal &new_val,
                               SsaState *st, bool check_bounds, std::vector<ReturnEdge> *try_rets,
                               const SsaState *tx_rollback) {
  if (!target || !st) return;
  if (target->kind == ExprKind::ident) {
    st->locals[to_std(target->text)] = new_val;
    return;
  }
  if (target->kind == ExprKind::index) {
    SymVal cv = ctx.lower_expr(target->lhs, st, nullptr, check_bounds, try_rets, tx_rollback);
    SymVal iv = ctx.lower_expr(target->rhs, st, nullptr, check_bounds, try_rets, tx_rollback);
    if (cv.kind != SymVal::View || iv.kind != SymVal::Scalar) {
      ctx.mark_unsupported(target->loc, "unsupported indexed assignment target");
      return;
    }
    int32_t idx64 = ctx.cast_bv(iv.node, iv.width, iv.is_signed, 64);
    if (check_bounds && ctx.inline_depth == 0 && st->reachable) {
      int32_t ge0 = iv.is_signed ? ctx.dag.mk_bin(PV_SLE, 1, ctx.dag.c_bv(0, 64), idx64) : ctx.dag.n_true;
      int32_t ltn = iv.is_signed ? ctx.dag.mk_bin(PV_SLT, 1, idx64, cv.count_node)
                                 : ctx.dag.mk_bin(PV_ULT, 1, idx64, cv.count_node);
      ctx.add_obl(*st, OblKind::no_traps, target->loc, ctx.dag.mk_and(ge0, ltn), "write index bounds check");
    }
    ctx.write_view_elem(cv, idx64, new_val, st, target->loc);
    return;
  }
  if (target->kind == ExprKind::field && target->field_index >= 0) {
    SymVal parent = ctx.lower_expr(target->lhs, st, nullptr, check_bounds, try_rets, tx_rollback);
    if (parent.kind != SymVal::Struct || (size_t)target->field_index >= parent.fields.size()) {
      ctx.mark_unsupported(target->loc, "unsupported struct field assignment target");
      return;
    }
    parent.fields[(size_t)target->field_index] = new_val;
    write_lvalue_place(ctx, target->lhs, parent, st, false, try_rets, tx_rollback);
    return;
  }
  ctx.mark_unsupported(target->loc, "unsupported assignment lvalue in #prove");
}

extern void lower_stmt_impl(VcgCtx &ctx, const Stmt *s, SsaState *st, std::vector<ReturnEdge> *rets,
                            std::vector<SsaState> *breaks, std::vector<SsaState> *conts,
                            const SsaState *tx_rollback, const SsaState *proc_entry);

void VcgCtx::lower_stmt(const Stmt *s, SsaState *st, std::vector<ReturnEdge> *rets,
                        std::vector<SsaState> *breaks, std::vector<SsaState> *conts,
                        const SsaState *tx_rollback) {
  lower_stmt_impl(*this, s, st, rets, breaks, conts, tx_rollback, nullptr);
}

#endif  // !COAX_BOOTSTRAP_IMPORTER

}  // namespace coax::prove_detail
