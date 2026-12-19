// Modular SSA Verification Condition Generator (VCG) for `#prove` (`#29`).

namespace coax::prove_detail {

#ifndef COAX_BOOTSTRAP_IMPORTER

struct StoreOp {
  int32_t aid = -1;
  int32_t idx_node = -1;
  int32_t val_node = -1;
};

struct SsaState {
  std::unordered_map<std::string, SymVal> locals;
  std::vector<int32_t> arr_nodes;
  std::vector<StoreOp> store_log;
  int32_t path_cond = -1;
  int32_t contract_wd = -1; // well-definedness (non-overflow) facts accumulated while lowering contract sub-expressions
  bool reachable = true;
};

struct ReturnEdge {
  int32_t cond = -1;
  SymVal val;
  SsaState post_state;
};

struct LeafCol {
  Type type = nullptr;
  uint32_t width = 64;
  bool is_signed = false;
  std::string suffix;
};

struct VcgCtx {
  File *file = nullptr;
  const ProcDecl *root_proc = nullptr;
  EmitOptions opts;
  IrDag dag;
  std::vector<ProveObligation> obligations;
  bool unsupported = false;
  Loc unsupported_loc{};
  std::string unsupported_reason;
  uint32_t next_uf_id = 1000;
  struct SliceSumUse {
    int32_t aid = -1;
    int32_t offset_node = -1;
    int32_t count_node = -1;
    int32_t sum_node = -1;
  };
  std::vector<SliceSumUse> slice_sum_uses;
  std::vector<std::pair<int32_t, int32_t>> base_select_sites; // (aid, phys_idx)
  std::unordered_map<const ProcDecl *, uint32_t> proc_uf_ids;
  int inline_depth = 0;

  void mark_unsupported(Loc loc, const std::string &why) {
    if (!unsupported) {
      unsupported = true;
      unsupported_loc = loc.line ? loc : (root_proc ? root_proc->loc : Loc{});
      unsupported_reason = why;
    }
  }

  static Type phys_type(Type t) {
    while (t && t->physical) t = t->physical;
    return t;
  }

  static bool scalar_type_info(Type t, uint32_t *w, bool *is_signed, bool *is_bool = nullptr) {
    t = phys_type(t);
    if (!t) return false;
    if (t == &T_BOOL || t->kind == TypeKind::bool_) {
      *w = 1; *is_signed = false; if (is_bool) *is_bool = true; return true;
    }
    if (t->kind == TypeKind::integer) {
      if (t->bits != 8 && t->bits != 16 && t->bits != 32 && t->bits != 64) return false;
      *w = (uint32_t)t->bits; *is_signed = t->is_signed; if (is_bool) *is_bool = false; return true;
    }
    if (t->kind == TypeKind::untyped_int) {
      *w = 64; *is_signed = true; if (is_bool) *is_bool = false; return true;
    }
    if (t->kind == TypeKind::enum_ && t->elem) {
      return scalar_type_info(t->elem, w, is_signed, is_bool);
    }
    return false;
  }

  bool collect_leaf_cols(Type t, const std::string &prefix, std::vector<LeafCol> *out, Loc loc) {
    t = phys_type(t);
    uint32_t w = 0; bool sgn = false;
    if (scalar_type_info(t, &w, &sgn)) {
      out->push_back({t, w, sgn, prefix});
      return true;
    }
    if (t && t->kind == TypeKind::struct_ && t->struct_decl) {
      for (const Field &f : t->struct_decl->fields) {
        std::string sub = prefix.empty() ? to_std(f.name) : (prefix + "." + to_std(f.name));
        if (!collect_leaf_cols(f.type, sub, out, loc)) return false;
      }
      return true;
    }
    mark_unsupported(loc, "unsupported slice/array element type '" + (t ? t->name : std::string("?")) + "'");
    return false;
  }

  int32_t cast_bv(int32_t node, uint32_t from_w, bool from_signed, uint32_t to_w) {
    if (from_w == to_w) return node;
    if (to_w < from_w) return dag.mk_unary(PV_BV_TRUNC, to_w, node);
    return dag.mk_unary(from_signed ? PV_BV_SEXT : PV_BV_ZEXT, to_w, node);
  }

  void add_obl_rec(int32_t path_node, OblKind kind, Loc loc, int32_t cond_node, const std::string &desc, int depth) {
    if (cond_node == dag.n_true || path_node == dag.n_false) return;
    if (depth < 24 && cond_node >= 0 && (size_t)cond_node < dag.nodes.size()) {
      const auto nd = dag.nodes[(size_t)cond_node];
      if (nd.op == PV_AND) {
        add_obl_rec(path_node, kind, loc, (int32_t)nd.a, desc, depth + 1);
        add_obl_rec(path_node, kind, loc, (int32_t)nd.b, desc, depth + 1);
        return;
      }
      if (nd.op == PV_IMP) {
        add_obl_rec(dag.mk_and(path_node, (int32_t)nd.a), kind, loc, (int32_t)nd.b, desc, depth + 1);
        return;
      }
      if (nd.op == PV_OR) {
        // Move negated LHS into path_node (`a || b`  <==>  `!a ==> b`) so `b` (`b1 && b2`) splits into Horn clauses!
        add_obl_rec(dag.mk_and(path_node, dag.mk_not((int32_t)nd.a)), kind, loc, (int32_t)nd.b, desc, depth + 1);
        return;
      }
    }
    obligations.push_back({kind, loc, desc, cond_node, path_node});
  }

  void add_obl(const SsaState &st, OblKind kind, Loc loc, int32_t cond_node, const std::string &desc) {
    if (!st.reachable || inline_depth > 0) return;
    add_obl_rec(st.path_cond, kind, loc, cond_node, desc, 0);
  }

  int32_t enum_domain_constraint(Type t, int32_t val_node) {
    t = phys_type(t);
    if (!t || t->kind != TypeKind::enum_ || !t->enum_decl || t->enum_decl->flags || t->enum_decl->members.count == 0)
      return dag.n_true;
    uint32_t w = 64; bool sgn = false;
    if (!scalar_type_info(t, &w, &sgn)) return dag.n_true;
    int32_t disj = dag.n_false;
    for (const EnumMember &m : t->enum_decl->members) {
      disj = dag.mk_or(disj, dag.mk_bin(PV_EQ, 1, val_node, dag.c_bv(m.bits, w)));
    }
    return disj;
  }

  SymVal fresh_sym_val(Type t, const std::string &name, bool is_param, bool is_internal, SsaState *st, Loc loc) {
    t = phys_type(t);
    SymVal v;
    v.type = t;
    if (!t || t == &T_VOID || t->kind == TypeKind::void_) { v.kind = SymVal::Void; return v; }
    uint32_t w = 0; bool sgn = false, is_b = false;
    if (scalar_type_info(t, &w, &sgn, &is_b)) {
      v.kind = SymVal::Scalar; v.width = w; v.is_signed = sgn;
      int32_t vid = dag.alloc_var({name, t, w, sgn, is_b, is_param, false, -1, -1, is_internal});
      v.node = dag.var_node(vid);
      if (st) st->path_cond = dag.mk_and(st->path_cond, enum_domain_constraint(t, v.node));
      return v;
    }
    if (t->kind == TypeKind::struct_ && t->struct_decl) {
      v.kind = SymVal::Struct;
      for (const Field &f : t->struct_decl->fields) {
        v.fields.push_back(fresh_sym_val(f.type, name + "." + to_std(f.name), is_param, is_internal, st, loc));
      }
      if (st) assume_struct_invariants(v, st);
      return v;
    }
    if (t->kind == TypeKind::optional) {
      v.kind = SymVal::Optional;
      int32_t hvid = dag.alloc_var({name + ".?has", &T_BOOL, 1, false, true, is_param, false, -1, -1, is_internal});
      v.node = dag.var_node(hvid);
      SymVal inner = fresh_sym_val(t->elem, name + ".?val", is_param, is_internal, st, loc);
      if (inner.kind == SymVal::Scalar && v.node >= 0 && dag.nodes[(size_t)inner.node].op == PV_VAR) {
        dag.vars[(size_t)hvid].opt_val_vid = (int32_t)dag.nodes[(size_t)inner.node].a;
      }
      v.fields.push_back(std::move(inner));
      return v;
    }
    if (t->kind == TypeKind::result) {
      v.kind = SymVal::Result;
      int32_t ok_vid = dag.alloc_var({name + ".?ok", &T_BOOL, 1, false, true, is_param, false, -1, -1, is_internal});
      v.node = dag.var_node(ok_vid);
      v.fields.push_back(fresh_sym_val(t->elem, name + ".ok", is_param, is_internal, st, loc));
      v.fields.push_back(fresh_sym_val(t->sum_error, name + ".err", is_param, is_internal, st, loc));
      return v;
    }
    if (t->kind == TypeKind::view || t->kind == TypeKind::string_ || t->kind == TypeKind::array) {
      Type elem_t = (t->kind == TypeKind::string_) ? &T_U8 : t->elem;
      std::vector<LeafCol> cols;
      if (!collect_leaf_cols(elem_t, "", &cols, loc) || cols.empty()) return v;
      v.kind = SymVal::View;
      v.offset_node = dag.c_bv(0, 64);
      int32_t len_vid = -1;
      if (t->kind == TypeKind::array) {
        v.is_fixed_array = true;
        v.count_node = dag.c_bv((uint64_t)t->length, 64);
      } else {
        len_vid = dag.alloc_var({name + ".count", T_INT, 64, true, false, is_param, true, -1, -1, is_internal});
        v.count_node = dag.var_node(len_vid);
        if (st) {
          st->path_cond = dag.mk_and(st->path_cond, dag.mk_and(
              dag.mk_bin(PV_SLE, 1, dag.c_bv(0, 64), v.count_node),
              dag.mk_bin(PV_SLE, 1, v.count_node, dag.c_bv((uint64_t)INT64_MAX, 64))));
        }
      }
      for (size_t ci = 0; ci < cols.size(); ++ci) {
        int32_t aid = dag.alloc_arr({name + (cols[ci].suffix.empty() ? "" : ("." + cols[ci].suffix)),
                                     cols[ci].type, cols[ci].width, cols[ci].is_signed,
                                     len_vid, t->kind == TypeKind::array ? (int32_t)t->length : -1,
                                     t->kind == TypeKind::string_});
        if (ci == 0 && len_vid >= 0) dag.vars[(size_t)len_vid].slice_arr_id = aid;
        int32_t anode = dag.arr_node(aid);
        v.base_aids.push_back(aid);
        v.arr_nodes.push_back(anode);
        if (st) {
          if ((size_t)aid >= st->arr_nodes.size()) st->arr_nodes.resize((size_t)aid + 1, -1);
          st->arr_nodes[(size_t)aid] = anode;
        }
      }
      return v;
    }
    mark_unsupported(loc, "unsupported parameter/local type '" + t->name + "' in #prove");
    return v;
  }

  SymVal ite_sym(int32_t c, const SymVal &a, const SymVal &b) {
    if (c == dag.n_true) return a;
    if (c == dag.n_false) return b;
    SymVal out = a;
    if (a.kind == SymVal::Scalar) {
      out.node = dag.mk_ite(c, a.node, b.node);
    } else if (a.kind == SymVal::Struct) {
      for (size_t i = 0; i < a.fields.size() && i < b.fields.size(); ++i)
        out.fields[i] = ite_sym(c, a.fields[i], b.fields[i]);
    } else if (a.kind == SymVal::Optional || a.kind == SymVal::Result) {
      out.node = dag.mk_ite(c, a.node, b.node);
      for (size_t i = 0; i < a.fields.size() && i < b.fields.size(); ++i)
        out.fields[i] = ite_sym(c, a.fields[i], b.fields[i]);
    } else if (a.kind == SymVal::View && a.base_aids == b.base_aids) {
      out.offset_node = dag.mk_ite(c, a.offset_node, b.offset_node);
      out.count_node = dag.mk_ite(c, a.count_node, b.count_node);
    }
    return out;
  }

  SsaState merge_states(const SsaState &base, int32_t cond, const SsaState &t_st, const SsaState &e_st) {
    if (cond == dag.n_true) return t_st;
    if (cond == dag.n_false) return e_st;
    if (!t_st.reachable && !e_st.reachable) { SsaState u = base; u.reachable = false; u.path_cond = dag.n_false; return u; }
    if (!t_st.reachable) return e_st;
    if (!e_st.reachable) return t_st;
    SsaState out = base;
    out.reachable = true;
    out.path_cond = dag.mk_or(t_st.path_cond, e_st.path_cond);
    for (auto &[k, base_v] : out.locals) {
      auto it_t = t_st.locals.find(k);
      auto it_e = e_st.locals.find(k);
      if (it_t != t_st.locals.end() && it_e != e_st.locals.end())
        base_v = ite_sym(cond, it_t->second, it_e->second);
    }
    // Replay predicated stores made after base.store_log.size() so array nodes stay pure STORE chains!
    out.arr_nodes = base.arr_nodes;
    out.store_log = base.store_log;
    const size_t base_log_n = base.store_log.size();
    for (size_t i = base_log_n; i < t_st.store_log.size(); ++i) {
      const auto &op = t_st.store_log[i];
      int32_t cur = out.arr_nodes[(size_t)op.aid];
      uint32_t ew = dag.arrs[(size_t)op.aid].elem_width;
      int32_t pv = dag.mk_ite(cond, op.val_node, dag.mk_select(ew, cur, op.idx_node));
      out.arr_nodes[(size_t)op.aid] = dag.mk_store(cur, op.idx_node, pv);
      out.store_log.push_back({op.aid, op.idx_node, pv});
    }
    int32_t ncond = dag.mk_not(cond);
    for (size_t i = base_log_n; i < e_st.store_log.size(); ++i) {
      const auto &op = e_st.store_log[i];
      int32_t cur = out.arr_nodes[(size_t)op.aid];
      uint32_t ew = dag.arrs[(size_t)op.aid].elem_width;
      int32_t pv = dag.mk_ite(ncond, op.val_node, dag.mk_select(ew, cur, op.idx_node));
      out.arr_nodes[(size_t)op.aid] = dag.mk_store(cur, op.idx_node, pv);
      out.store_log.push_back({op.aid, op.idx_node, pv});
    }
    return out;
  }

  int32_t eval_slice_col_sum(int32_t arr_node, int32_t aid, int32_t offset_node, int32_t count_node) {
    if (arr_node < 0) return dag.c_bv(0, 64);
    const auto &nd = dag.nodes[(size_t)arr_node];
    if (nd.op == PV_STORE) {
      int32_t prev_sum = eval_slice_col_sum((int32_t)nd.a, aid, offset_node, count_node);
      int32_t idx = (int32_t)nd.b;
      int32_t end_node = dag.mk_bin(PV_BV_ADD, 64, offset_node, count_node);
      int32_t in_rng = dag.mk_and(dag.mk_bin(PV_SLE, 1, offset_node, idx), dag.mk_bin(PV_SLT, 1, idx, end_node));
      uint32_t ew = dag.arrs[(size_t)aid].elem_width;
      bool esgn = dag.arrs[(size_t)aid].elem_signed;
      int32_t old_v = cast_bv(dag.mk_select(ew, (int32_t)nd.a, idx), ew, esgn, 64);
      int32_t new_v = cast_bv((int32_t)nd.c, ew, esgn, 64);
      // Cancel `old_v` algebraically when `new_v = old_v +- amt` so `prev_sum +- amt` stays linear & overflow-free in omega!
      int32_t delta_sum = -1;
      const auto nnd = dag.nodes[(size_t)new_v];
      if (nnd.op == PV_BV_ADD && (int32_t)nnd.a == old_v)
        delta_sum = dag.mk_bin(PV_BV_ADD, 64, prev_sum, (int32_t)nnd.b);
      else if (nnd.op == PV_BV_ADD && (int32_t)nnd.b == old_v)
        delta_sum = dag.mk_bin(PV_BV_ADD, 64, prev_sum, (int32_t)nnd.a);
      else if (nnd.op == PV_BV_SUB && (int32_t)nnd.a == old_v)
        delta_sum = dag.mk_bin(PV_BV_SUB, 64, prev_sum, (int32_t)nnd.b);
      else
        delta_sum = dag.mk_bin(PV_BV_ADD, 64, prev_sum, dag.mk_bin(PV_BV_SUB, 64, new_v, old_v));
      return dag.mk_ite(in_rng, delta_sum, prev_sum);
    }
    int32_t uf = dag.mk_uf(900000u + (uint32_t)aid, 64, {offset_node, count_node});
    bool dup = false;
    for (const auto &su : slice_sum_uses)
      if (su.aid == aid && su.offset_node == offset_node && su.count_node == count_node) { dup = true; break; }
    if (!dup) slice_sum_uses.push_back({aid, offset_node, count_node, uf});
    return uf;
  }

  void assume_struct_invariants(const SymVal &val, SsaState *st);
  void check_struct_invariants(const SymVal &val, SsaState *st, Loc loc, const std::string &ctx_desc);
  SymVal default_sym_val(Type t, SsaState *st, Loc loc);
  SymVal read_view_elem(const SymVal &view, int32_t idx64, SsaState *st, Loc loc);
  void write_view_elem(const SymVal &view, int32_t idx64, const SymVal &val, SsaState *st, Loc loc);
  SymVal lower_expr(const Expr *e, SsaState *st, const SsaState *old_state = nullptr,
                    bool check_traps = true, std::vector<ReturnEdge> *try_rets = nullptr,
                    const SsaState *tx_rollback = nullptr);
  void lower_stmt(const Stmt *s, SsaState *st, std::vector<ReturnEdge> *rets,
                  std::vector<SsaState> *breaks, std::vector<SsaState> *conts,
                  const SsaState *tx_rollback);
};

#endif  // !COAX_BOOTSTRAP_IMPORTER

}  // namespace coax::prove_detail
