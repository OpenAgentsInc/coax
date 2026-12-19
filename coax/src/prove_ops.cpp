// Expression, checked-arithmetic trap obligation, cast, and modular/observer call lowering.

namespace coax::prove_detail {

#ifndef COAX_BOOTSTRAP_IMPORTER

static int32_t sym_eq_node(IrDag &dag, const SymVal &a, const SymVal &b) {
  if (a.kind != b.kind) return dag.n_false;
  if (a.kind == SymVal::Void) return dag.n_true;
  if (a.kind == SymVal::Scalar) return dag.mk_bin(PV_EQ, 1, a.node, b.node);
  if (a.kind == SymVal::Struct) {
    int32_t res = dag.n_true;
    for (size_t i = 0; i < a.fields.size() && i < b.fields.size(); ++i)
      res = dag.mk_and(res, sym_eq_node(dag, a.fields[i], b.fields[i]));
    return res;
  }
  if (a.kind == SymVal::Optional && !a.fields.empty() && !b.fields.empty()) {
    int32_t both_none = dag.mk_and(dag.mk_not(a.node), dag.mk_not(b.node));
    int32_t both_some = dag.mk_and(dag.mk_and(a.node, b.node), sym_eq_node(dag, a.fields[0], b.fields[0]));
    return dag.mk_or(both_none, both_some);
  }
  if (a.kind == SymVal::Result && a.fields.size() >= 2 && b.fields.size() >= 2) {
    int32_t both_ok = dag.mk_and(dag.mk_and(a.node, b.node), sym_eq_node(dag, a.fields[0], b.fields[0]));
    int32_t both_err = dag.mk_and(dag.mk_and(dag.mk_not(a.node), dag.mk_not(b.node)), sym_eq_node(dag, a.fields[1], b.fields[1]));
    return dag.mk_or(both_ok, both_err);
  }
  return dag.n_false;
}

static bool proc_may_write(const ProcDecl *p) {
  if (!p || p->pure_decl) return false;
  if (!p->effect_present) return true;
  for (const EffectName &en : p->effect_names)
    if (str_eq(en.name, "writes")) return true;
  return false;
}

SymVal VcgCtx::lower_expr(const Expr *e, SsaState *st, const SsaState *old_state,
                          bool check_traps, std::vector<ReturnEdge> *try_rets,
                          const SsaState *tx_rollback) {
  if (!e || !st) return SymVal{};
  Type et = phys_type(e->type);
  uint32_t ew = 64; bool esgn = true, ebool = false;
  const bool is_sc = scalar_type_info(et, &ew, &esgn, &ebool);
  const bool emit_traps = check_traps && inline_depth == 0 && st->reachable;

  switch (e->kind) {
    case ExprKind::int_lit:
    case ExprKind::enum_value: {
      SymVal v; v.kind = SymVal::Scalar; v.type = et; v.width = is_sc ? ew : 64; v.is_signed = is_sc ? esgn : true;
      v.node = dag.c_bv(e->int_value, v.width);
      return v;
    }
    case ExprKind::bool_lit: {
      SymVal v; v.kind = SymVal::Scalar; v.type = &T_BOOL; v.width = 1; v.is_signed = false;
      v.node = dag.c_bool(e->int_value != 0);
      return v;
    }
    case ExprKind::null_: {
      return default_sym_val(et, st, e->loc);
    }
    case ExprKind::some: {
      SymVal v; v.kind = SymVal::Optional; v.type = et; v.node = dag.n_true;
      v.fields.push_back(lower_expr(e->lhs, st, old_state, check_traps, try_rets, tx_rollback));
      return v;
    }
    case ExprKind::sum: {
      if (et && et->kind == TypeKind::result) {
        SymVal v = default_sym_val(et, st, e->loc);
        const bool is_ok_v = (e->sum_variant == 0);
        v.node = dag.c_bool(is_ok_v);
        if (e->lhs) v.fields[is_ok_v ? 0 : 1] = lower_expr(e->lhs, st, old_state, check_traps, try_rets, tx_rollback);
        check_struct_invariants(v, st, e->loc, "Result construction");
        return v;
      }
      mark_unsupported(e->loc, "union sum construction outside #prove fragment");
      return SymVal{};
    }
    case ExprKind::old_: {
      if (!old_state) { mark_unsupported(e->loc, "old(...) without entry state snapshot"); return SymVal{}; }
      SsaState snap = *old_state;
      snap.path_cond = st->path_cond;
      int saved = inline_depth; inline_depth++;
      SymVal res = lower_expr(e->lhs, &snap, nullptr, false);
      inline_depth = saved;
      return res;
    }
    case ExprKind::ident: {
      if (e->constant) {
        int saved = inline_depth; inline_depth++;
        SymVal cv = lower_expr(e->constant->expr, st, old_state, false);
        inline_depth = saved;
        if (is_sc && cv.kind == SymVal::Scalar && cv.width != ew)
          cv.node = cast_bv(cv.node, cv.width, cv.is_signed, ew), cv.width = ew, cv.is_signed = esgn;
        cv.type = et;
        return cv;
      }
      auto it = st->locals.find(to_std(e->text));
      if (it != st->locals.end()) return it->second;
      mark_unsupported(e->loc, "unresolved identifier '" + to_std(e->text) + "' in #prove");
      return SymVal{};
    }
    case ExprKind::field: {
      if (str_eq(e->text, "count") && e->lhs) {
        Type lt = phys_type(e->lhs->type);
        if (lt && lt->kind == TypeKind::array) {
          SymVal v; v.kind = SymVal::Scalar; v.type = T_INT; v.width = 64; v.is_signed = true;
          v.node = dag.c_bv((uint64_t)lt->length, 64);
          return v;
        }
        SymVal lv = lower_expr(e->lhs, st, old_state, check_traps, try_rets, tx_rollback);
        if (lv.kind == SymVal::View) {
          SymVal v; v.kind = SymVal::Scalar; v.type = T_INT; v.width = 64; v.is_signed = true;
          v.node = lv.count_node;
          return v;
        }
      }
      SymVal lv = lower_expr(e->lhs, st, old_state, check_traps, try_rets, tx_rollback);
      if (lv.kind == SymVal::Struct && e->field_index >= 0 && (size_t)e->field_index < lv.fields.size())
        return lv.fields[(size_t)e->field_index];
      mark_unsupported(e->loc, "unsupported field access '." + to_std(e->text) + "'");
      return SymVal{};
    }
    case ExprKind::index: {
      SymVal cv = lower_expr(e->lhs, st, old_state, check_traps, try_rets, tx_rollback);
      SymVal iv = lower_expr(e->rhs, st, old_state, check_traps, try_rets, tx_rollback);
      if (cv.kind != SymVal::View || iv.kind != SymVal::Scalar) {
        mark_unsupported(e->loc, "unsupported index operation in #prove");
        return SymVal{};
      }
      int32_t idx64 = cast_bv(iv.node, iv.width, iv.is_signed, 64);
      if (emit_traps) {
        int32_t ge0 = iv.is_signed ? dag.mk_bin(PV_SLE, 1, dag.c_bv(0, 64), idx64) : dag.n_true;
        int32_t ltn = iv.is_signed ? dag.mk_bin(PV_SLT, 1, idx64, cv.count_node)
                                   : dag.mk_bin(PV_ULT, 1, idx64, cv.count_node);
        add_obl(*st, OblKind::no_traps, e->loc, dag.mk_and(ge0, ltn), "index bounds check");
      }
      return read_view_elem(cv, idx64, st, e->loc);
    }
    case ExprKind::slice: {
      SymVal cv = lower_expr(e->lhs, st, old_state, check_traps, try_rets, tx_rollback);
      if (cv.kind != SymVal::View) { mark_unsupported(e->loc, "unsupported slice base"); return SymVal{}; }
      int32_t lo64 = dag.c_bv(0, 64), hi64 = cv.count_node;
      if (e->rhs) {
        SymVal lv = lower_expr(e->rhs, st, old_state, check_traps, try_rets, tx_rollback);
        lo64 = cast_bv(lv.node, lv.width, lv.is_signed, 64);
      }
      if (e->third) {
        SymVal hv = lower_expr(e->third, st, old_state, check_traps, try_rets, tx_rollback);
        hi64 = cast_bv(hv.node, hv.width, hv.is_signed, 64);
      }
      if (emit_traps && (e->rhs || e->third)) {
        int32_t ok_b = dag.mk_and(dag.mk_bin(PV_SLE, 1, dag.c_bv(0, 64), lo64),
                       dag.mk_and(dag.mk_bin(PV_SLE, 1, lo64, hi64), dag.mk_bin(PV_SLE, 1, hi64, cv.count_node)));
        add_obl(*st, OblKind::no_traps, e->loc, ok_b, "sub-slice bounds 0 <= lo <= hi <= count");
      }
      SymVal out = cv;
      out.type = et;
      out.is_fixed_array = false;
      out.offset_node = dag.mk_bin(PV_BV_ADD, 64, cv.offset_node, lo64);
      out.count_node = dag.mk_bin(PV_BV_SUB, 64, hi64, lo64);
      return out;
    }
    case ExprKind::struct_lit: {
      SymVal v = default_sym_val(et, st, e->loc);
      for (const FieldInit &fi : e->fields) {
        SymVal fv = lower_expr(fi.value, st, old_state, check_traps, try_rets, tx_rollback);
        if (fi.field >= 0 && (size_t)fi.field < v.fields.size()) v.fields[(size_t)fi.field] = fv;
      }
      check_struct_invariants(v, st, e->loc, "struct literal '" + (et ? et->name : std::string("?")) + "'");
      return v;
    }
    case ExprKind::ifx: {
      SymVal c = lower_expr(e->lhs, st, old_state, check_traps, try_rets, tx_rollback);
      if (c.kind != SymVal::Scalar || c.width != 1) { mark_unsupported(e->loc, "non-bool ifx condition"); return SymVal{}; }
      SsaState ts = *st, fs = *st;
      ts.path_cond = dag.mk_and(st->path_cond, c.node);
      fs.path_cond = dag.mk_and(st->path_cond, dag.mk_not(c.node));
      SymVal tv = lower_expr(e->rhs, &ts, old_state, check_traps, try_rets, tx_rollback);
      SymVal fv = lower_expr(e->third, &fs, old_state, check_traps, try_rets, tx_rollback);
      return ite_sym(c.node, tv, fv);
    }
    case ExprKind::or_else: {
      SymVal lv = lower_expr(e->lhs, st, old_state, check_traps, try_rets, tx_rollback);
      if ((lv.kind == SymVal::Optional || lv.kind == SymVal::Result) && !lv.fields.empty()) {
        SsaState fs = *st;
        fs.path_cond = dag.mk_and(st->path_cond, dag.mk_not(lv.node));
        SymVal fb = lower_expr(e->rhs, &fs, old_state, check_traps, try_rets, tx_rollback);
        return ite_sym(lv.node, lv.fields[0], fb);
      }
      mark_unsupported(e->loc, "unsupported or_else operand");
      return SymVal{};
    }
    case ExprKind::try_: {
      SymVal lv = lower_expr(e->lhs, st, old_state, check_traps, try_rets, tx_rollback);
      if (!try_rets) { mark_unsupported(e->loc, "'try' outside statement context"); return SymVal{}; }
      if (lv.kind == SymVal::Optional && !lv.fields.empty()) {
        int32_t fail_c = dag.mk_and(st->path_cond, dag.mk_not(lv.node));
        if (fail_c != dag.n_false) {
          SsaState fail_st = tx_rollback ? *tx_rollback : *st;
          fail_st.path_cond = fail_c;
          try_rets->push_back({fail_c, default_sym_val(e->propagate_type, st, e->loc), fail_st});
        }
        st->path_cond = dag.mk_and(st->path_cond, lv.node);
        if (st->path_cond == dag.n_false) st->reachable = false;
        return lv.fields[0];
      }
      if (lv.kind == SymVal::Result && lv.fields.size() >= 2) {
        int32_t fail_c = dag.mk_and(st->path_cond, dag.mk_not(lv.node));
        if (fail_c != dag.n_false) {
          SsaState fail_st = tx_rollback ? *tx_rollback : *st;
          fail_st.path_cond = fail_c;
          SymVal prop = default_sym_val(e->propagate_type, st, e->loc);
          prop.node = dag.n_false;
          if (prop.fields.size() >= 2) prop.fields[1] = lv.fields[1];
          try_rets->push_back({fail_c, prop, fail_st});
        }
        st->path_cond = dag.mk_and(st->path_cond, lv.node);
        if (st->path_cond == dag.n_false) st->reachable = false;
        return lv.fields[0];
      }
      mark_unsupported(e->loc, "unsupported 'try' operand");
      return SymVal{};
    }
    default:
      break;
  }

  // Remaining unary, binary, cast, and call cases implemented in lower_expr_ops:
  extern SymVal lower_expr_ops(VcgCtx &ctx, const Expr *e, SsaState *st, const SsaState *old_state,
                               bool check_traps, std::vector<ReturnEdge> *try_rets, const SsaState *tx_rollback);
  return lower_expr_ops(*this, e, st, old_state, check_traps, try_rets, tx_rollback);
}

#endif  // !COAX_BOOTSTRAP_IMPORTER

}  // namespace coax::prove_detail

namespace coax::prove_detail {

#ifndef COAX_BOOTSTRAP_IMPORTER

static SymVal eval_int_binop(VcgCtx &ctx, Tok op, const SymVal &a, const SymVal &b, Type res_t,
                             SsaState *st, Loc loc, bool emit_traps) {
  IrDag &dag = ctx.dag;
  uint32_t w = a.width;
  bool sgn = a.is_signed;
  SymVal out;
  out.type = VcgCtx::phys_type(res_t);
  if (op == Tok::shl || op == Tok::shr) {
    if (emit_traps) {
      int32_t ok_s = b.is_signed
                         ? dag.mk_and(dag.mk_bin(PV_SLE, 1, dag.c_bv(0, b.width), b.node),
                                      dag.mk_bin(PV_SLT, 1, b.node, dag.c_bv(w, b.width)))
                         : dag.mk_bin(PV_ULT, 1, b.node, dag.c_bv(w, b.width));
      ctx.add_obl(*st, OblKind::no_traps, loc, ok_s, "shift amount in 0..<" + std::to_string(w));
    }
    int32_t sh = ctx.cast_bv(b.node, b.width, false, w);
    uint32_t pv = (op == Tok::shl) ? PV_BV_SHL : (sgn ? PV_BV_ASHR : PV_BV_LSHR);
    out.kind = SymVal::Scalar; out.width = w; out.is_signed = sgn;
    out.node = dag.mk_bin(pv, w, a.node, sh);
    return out;
  }
  int32_t bn = (b.width == w) ? b.node : ctx.cast_bv(b.node, b.width, b.is_signed, w);
  if (op == Tok::eqeq || op == Tok::noteq || op == Tok::lt || op == Tok::le || op == Tok::gt || op == Tok::ge) {
    out.kind = SymVal::Scalar; out.width = 1; out.is_signed = false;
    if (op == Tok::eqeq) out.node = dag.mk_bin(PV_EQ, 1, a.node, bn);
    else if (op == Tok::noteq) out.node = dag.mk_bin(PV_NE, 1, a.node, bn);
    else if (op == Tok::lt) out.node = dag.mk_bin(sgn ? PV_SLT : PV_ULT, 1, a.node, bn);
    else if (op == Tok::le) out.node = dag.mk_bin(sgn ? PV_SLE : PV_ULE, 1, a.node, bn);
    else if (op == Tok::gt) out.node = dag.mk_bin(sgn ? PV_SLT : PV_ULT, 1, bn, a.node);
    else out.node = dag.mk_bin(sgn ? PV_SLE : PV_ULE, 1, bn, a.node);
    return out;
  }
  out.kind = SymVal::Scalar; out.width = w; out.is_signed = sgn;
  if (op == Tok::amp) { out.node = dag.mk_bin(PV_BV_AND, w, a.node, bn); return out; }
  if (op == Tok::pipe) { out.node = dag.mk_bin(PV_BV_OR, w, a.node, bn); return out; }
  if (op == Tok::caret) { out.node = dag.mk_bin(PV_BV_XOR, w, a.node, bn); return out; }
  if (op == Tok::plus || op == Tok::minus || op == Tok::star) {
    uint32_t ovf_op = (op == Tok::plus) ? (sgn ? PV_ADD_OVF_S : PV_ADD_OVF_U)
                    : (op == Tok::minus) ? (sgn ? PV_SUB_OVF_S : PV_SUB_OVF_U)
                                         : (sgn ? PV_MUL_OVF_S : PV_MUL_OVF_U);
    int32_t no_ovf = dag.mk_not(dag.mk_bin(ovf_op, 1, a.node, bn));
    auto make_linear_no_ovf = [&](bool use_mid, int32_t *hi_out, int32_t *lo_out) -> bool {
      if (!(sgn && w == 64 && (op == Tok::plus || op == Tok::minus))) return false;
      int32_t z64 = dag.c_bv(0, 64), max64 = dag.c_bv((uint64_t)INT64_MAX, 64);
      int32_t a_pos = dag.mk_bin(PV_SLT, 1, z64, a.node), a_ge0 = dag.mk_bin(PV_SLE, 1, z64, a.node);
      int32_t a_neg = dag.mk_bin(PV_SLT, 1, a.node, z64);
      int32_t b_pos = dag.mk_bin(PV_SLT, 1, z64, bn), b_neg = dag.mk_bin(PV_SLT, 1, bn, z64);
      if (use_mid) {
        constexpr uint64_t H = uint64_t(1) << 62, H1 = H - 1;
        int32_t h64 = dag.c_bv(H, 64), h1_64 = dag.c_bv(H1, 64);
        int32_t m_node = dag.var_node(dag.alloc_var({"$ovf_mid", T_INT, 64, true, false, false, false, -1, -1, true}));
        int32_t m_eq = dag.mk_bin(PV_EQ, 1, m_node, dag.mk_bin(PV_BV_SUB, 64, a.node, h64));
        if (op == Tok::plus)
          *hi_out = dag.mk_imp(dag.mk_and(dag.mk_and(a_ge0, b_pos), m_eq), dag.mk_bin(PV_SLE, 1, m_node, dag.mk_bin(PV_BV_SUB, 64, h1_64, bn)));
        else
          *hi_out = dag.mk_imp(dag.mk_and(dag.mk_and(a_ge0, b_neg), m_eq), dag.mk_bin(PV_SLE, 1, m_node, dag.mk_bin(PV_BV_ADD, 64, h1_64, bn)));
      } else {
        if (op == Tok::plus)
          *hi_out = dag.mk_imp(dag.mk_and(a_pos, b_pos), dag.mk_bin(PV_SLE, 1, a.node, dag.mk_bin(PV_BV_SUB, 64, max64, bn)));
        else
          *hi_out = dag.mk_imp(dag.mk_and(a_ge0, b_neg), dag.mk_bin(PV_SLE, 1, a.node, dag.mk_bin(PV_BV_ADD, 64, max64, bn)));
      }
      *lo_out = dag.mk_imp(dag.mk_and(a_neg, op == Tok::plus ? b_neg : b_pos), no_ovf);
      return true;
    };
    if (!ctx.opts.wrapping) {
      if (emit_traps) {
        int32_t hi_ok = -1, lo_ok = -1;
        int32_t obl_no_ovf = make_linear_no_ovf(true, &hi_ok, &lo_ok) ? dag.mk_or(no_ovf, dag.mk_and(hi_ok, lo_ok)) : no_ovf;
        ctx.add_obl(*st, OblKind::no_traps, loc, obl_no_ovf,
                    std::string("integer overflow check on '") + (op == Tok::plus ? "+" : op == Tok::minus ? "-" : "*") + "'");
      }
      st->path_cond = dag.mk_and(st->path_cond, no_ovf);
      if (st->contract_wd >= 0) st->contract_wd = dag.mk_and(st->contract_wd, no_ovf);
      else st->contract_wd = no_ovf;
    } else if (st->reachable && (op == Tok::plus || op == Tok::minus)) {
      // Under `--release` (`--arithmetic wrapping`), soundly record `no_ovf` for Omega whenever
      // `st->path_cond` already entails overflow-freedom (leaving genuinely wrapping ops untouched):
      auto quick_entails = [&](int32_t goal) -> bool {
        int32_t pnode = st->path_cond, gnode = goal;
        if (gnode >= 0 && dag.nodes[(size_t)gnode].op == PV_IMP) {
          pnode = dag.mk_and(pnode, (int32_t)dag.nodes[(size_t)gnode].a);
          gnode = (int32_t)dag.nodes[(size_t)gnode].b;
        }
        auto [pp, pg] = dag.prepare_vc_pair(pnode, gnode);
        if (pg == dag.n_true || pp == dag.n_false) return true;
        int32_t sp = dag.slice_relevant_path(pp, pg);
        int32_t nvc = dag.mk_and(sp, dag.mk_not(pg));
        if (nvc == dag.n_false) return true;
        ConeMapping cm = dag.extract_cone(nvc, pg);
        if (cm.overflow) return false;
        std::vector<uint64_t> vm(std::max<size_t>(1, cm.sub_vid_to_global.size()), 0);
        std::vector<coax_t_PV_ReadWitness> rm(4);
        auto r = PV_solve({cm.nodes.data(), (int64_t)cm.nodes.size()}, cm.root,
                          (int64_t)cm.sub_vid_to_global.size(), 8192,
                          {vm.data(), (int64_t)vm.size()}, {rm.data(), (int64_t)rm.size()});
        return r.status == PV_ST_UNSAT;
      };
      int32_t hi_ok = -1, lo_ok = -1;
      bool proved_no_ovf = make_linear_no_ovf(true, &hi_ok, &lo_ok) ? (quick_entails(hi_ok) && quick_entails(lo_ok))
                                                                    : quick_entails(no_ovf);
      if (proved_no_ovf) {
        st->path_cond = dag.mk_and(st->path_cond, no_ovf);
        if (st->contract_wd >= 0) st->contract_wd = dag.mk_and(st->contract_wd, no_ovf);
        else st->contract_wd = no_ovf;
      }
    }
    uint32_t bv_op = (op == Tok::plus) ? PV_BV_ADD : (op == Tok::minus) ? PV_BV_SUB : PV_BV_MUL;
    out.node = dag.mk_bin(bv_op, w, a.node, bn);
    return out;
  }
  if (op == Tok::slash || op == Tok::percent) {
    if (emit_traps) {
      int32_t nz = dag.mk_bin(PV_NE, 1, bn, dag.c_bv(0, w));
      if (sgn) {
        uint64_t tmin = uint64_t(1) << (w - 1);
        int32_t no_min_ovf = dag.mk_not(dag.mk_and(dag.mk_bin(PV_EQ, 1, a.node, dag.c_bv(tmin, w)),
                                                   dag.mk_bin(PV_EQ, 1, bn, dag.c_bv(bv_mask(w), w))));
        nz = dag.mk_and(nz, no_min_ovf);
      }
      ctx.add_obl(*st, OblKind::no_traps, loc, nz, "division/remainder safety check");
    }
    uint32_t bv_op = (op == Tok::slash) ? (sgn ? PV_BV_SDIV : PV_BV_UDIV) : (sgn ? PV_BV_SREM : PV_BV_UREM);
    out.node = dag.mk_bin(bv_op, w, a.node, bn);
    return out;
  }
  ctx.mark_unsupported(loc, "unsupported binary operator in #prove");
  return SymVal{};
}

SymVal lower_expr_ops(VcgCtx &ctx, const Expr *e, SsaState *st, const SsaState *old_state,
                      bool check_traps, std::vector<ReturnEdge> *try_rets, const SsaState *tx_rollback) {
  IrDag &dag = ctx.dag;
  Type et = VcgCtx::phys_type(e->type);
  const bool emit_traps = check_traps && ctx.inline_depth == 0 && st->reachable;

  if (e->kind == ExprKind::unary) {
    SymVal a = ctx.lower_expr(e->lhs, st, old_state, check_traps, try_rets, tx_rollback);
    if (e->op == Tok::bang) {
      if (e->trunc) {
        if (a.kind != SymVal::Optional || a.fields.empty()) { ctx.mark_unsupported(e->loc, "unsupported unwrap"); return SymVal{}; }
        if (emit_traps) ctx.add_obl(*st, OblKind::no_traps, e->loc, a.node, "optional unwrap '!' non-null check");
        return a.fields[0];
      }
      SymVal out; out.kind = SymVal::Scalar; out.type = &T_BOOL; out.width = 1;
      out.node = dag.mk_not(a.node);
      return out;
    }
    if (e->op == Tok::minus && a.kind == SymVal::Scalar) {
      if (emit_traps && !ctx.opts.wrapping && a.is_signed)
        ctx.add_obl(*st, OblKind::no_traps, e->loc, dag.mk_not(dag.mk_unary(PV_NEG_OVF_S, 1, a.node)), "unary '-' overflow check");
      SymVal out = a;
      out.node = dag.mk_unary(PV_BV_NEG, a.width, a.node);
      return out;
    }
    ctx.mark_unsupported(e->loc, "unsupported unary operator in #prove");
    return SymVal{};
  }

  if (e->kind == ExprKind::binary) {
    if (e->op == Tok::andand) {
      SymVal a = ctx.lower_expr(e->lhs, st, old_state, check_traps, try_rets, tx_rollback);
      if (a.node == dag.n_false) return a;
      SsaState rs = *st; rs.path_cond = dag.mk_and(st->path_cond, a.node); rs.reachable = (rs.path_cond != dag.n_false); rs.contract_wd = dag.n_true;
      SymVal b = ctx.lower_expr(e->rhs, &rs, old_state, check_traps, try_rets, tx_rollback);
      if (rs.contract_wd >= 0 && rs.contract_wd != dag.n_true) {
        int32_t wd_imp = dag.mk_imp(a.node, rs.contract_wd);
        st->path_cond = dag.mk_and(st->path_cond, wd_imp);
        st->contract_wd = (st->contract_wd >= 0) ? dag.mk_and(st->contract_wd, wd_imp) : wd_imp;
      }
      int32_t bn = (ctx.inline_depth > 0 && !check_traps) ? dag.mk_and(rs.contract_wd, b.node) : b.node;
      SymVal out; out.kind = SymVal::Scalar; out.type = &T_BOOL; out.width = 1;
      out.node = dag.mk_and(a.node, bn);
      return out;
    }
    if (e->op == Tok::oror) {
      SymVal a = ctx.lower_expr(e->lhs, st, old_state, check_traps, try_rets, tx_rollback);
      if (a.node == dag.n_true) return a;
      SsaState rs = *st; rs.path_cond = dag.mk_and(st->path_cond, dag.mk_not(a.node)); rs.reachable = (rs.path_cond != dag.n_false); rs.contract_wd = dag.n_true;
      SymVal b = ctx.lower_expr(e->rhs, &rs, old_state, check_traps, try_rets, tx_rollback);
      if (rs.contract_wd >= 0 && rs.contract_wd != dag.n_true) {
        int32_t wd_imp = dag.mk_imp(dag.mk_not(a.node), rs.contract_wd);
        st->path_cond = dag.mk_and(st->path_cond, wd_imp);
        st->contract_wd = (st->contract_wd >= 0) ? dag.mk_and(st->contract_wd, wd_imp) : wd_imp;
      }
      int32_t bn = (ctx.inline_depth > 0 && !check_traps) ? dag.mk_and(rs.contract_wd, b.node) : b.node;
      SymVal out; out.kind = SymVal::Scalar; out.type = &T_BOOL; out.width = 1;
      out.node = dag.mk_or(a.node, bn);
      return out;
    }
    SymVal a = ctx.lower_expr(e->lhs, st, old_state, check_traps, try_rets, tx_rollback);
    SymVal b = ctx.lower_expr(e->rhs, st, old_state, check_traps, try_rets, tx_rollback);
    if ((e->op == Tok::eqeq || e->op == Tok::noteq) && (a.kind != SymVal::Scalar || a.width == 1)) {
      int32_t eq = sym_eq_node(dag, a, b);
      SymVal out; out.kind = SymVal::Scalar; out.type = &T_BOOL; out.width = 1;
      out.node = (e->op == Tok::eqeq) ? eq : dag.mk_not(eq);
      return out;
    }
    if (a.kind == SymVal::Scalar && b.kind == SymVal::Scalar)
      return eval_int_binop(ctx, e->op, a, b, et, st, e->loc, emit_traps);
    ctx.mark_unsupported(e->loc, "unsupported binary operands in #prove");
    return SymVal{};
  }

  if (e->kind == ExprKind::cast) {
    SymVal a = ctx.lower_expr(e->lhs, st, old_state, check_traps, try_rets, tx_rollback);
    if (a.kind == SymVal::View && et && (et->kind == TypeKind::view || et->kind == TypeKind::string_)) {
      SymVal out = a;
      out.type = et;
      out.is_fixed_array = false;
      return out;
    }
    if (et && et->kind == TypeKind::optional && a.kind != SymVal::Optional) {
      SymVal out; out.kind = SymVal::Optional; out.type = et; out.node = dag.n_true;
      out.fields.push_back(a);
      return out;
    }
    uint32_t tw = 0; bool tsgn = false;
    if (a.kind == SymVal::Scalar && VcgCtx::scalar_type_info(et, &tw, &tsgn)) {
      if (emit_traps && !e->trunc && !ctx.opts.wrapping && a.width > 1 && tw > 1) {
        int32_t ok_c = dag.n_true;
        if (a.is_signed && !tsgn) {
          ok_c = dag.mk_bin(PV_SLE, 1, dag.c_bv(0, a.width), a.node);
          if (tw < a.width) ok_c = dag.mk_and(ok_c, dag.mk_bin(PV_SLE, 1, a.node, dag.c_bv(bv_mask(tw), a.width)));
        } else if (!a.is_signed && tsgn) {
          if (tw <= a.width) ok_c = dag.mk_bin(PV_ULE, 1, a.node, dag.c_bv((uint64_t(1) << (tw - 1)) - 1u, a.width));
        } else if (a.is_signed && tsgn && tw < a.width) {
          uint64_t tmin = (uint64_t)bv_sext_s64(uint64_t(1) << (tw - 1), tw);
          uint64_t tmax = (uint64_t(1) << (tw - 1)) - 1u;
          ok_c = dag.mk_and(dag.mk_bin(PV_SLE, 1, dag.c_bv(tmin, a.width), a.node),
                            dag.mk_bin(PV_SLE, 1, a.node, dag.c_bv(tmax, a.width)));
        } else if (!a.is_signed && !tsgn && tw < a.width) {
          ok_c = dag.mk_bin(PV_ULE, 1, a.node, dag.c_bv(bv_mask(tw), a.width));
        }
        ctx.add_obl(*st, OblKind::no_traps, e->loc, ok_c, "checked cast range to '" + et->name + "'");
      }
      SymVal out; out.kind = SymVal::Scalar; out.type = et; out.width = tw; out.is_signed = tsgn;
      out.node = ctx.cast_bv(a.node, a.width, a.is_signed, tw);
      return out;
    }
    ctx.mark_unsupported(e->loc, "unsupported cast to '" + (et ? et->name : std::string("?")) + "' in #prove");
    return SymVal{};
  }

  extern SymVal lower_call_and_lit(VcgCtx &ctx, const Expr *e, SsaState *st, const SsaState *old_state,
                                   bool check_traps, std::vector<ReturnEdge> *try_rets, const SsaState *tx_rollback);
  return lower_call_and_lit(ctx, e, st, old_state, check_traps, try_rets, tx_rollback);
}

#endif  // !COAX_BOOTSTRAP_IMPORTER

}  // namespace coax::prove_detail
