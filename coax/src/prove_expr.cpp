// Expression, SoA view access, struct invariant, and modular call lowering for `#prove`.

namespace coax::prove_detail {

#ifndef COAX_BOOTSTRAP_IMPORTER

void VcgCtx::assume_struct_invariants(const SymVal &val, SsaState *st) {
  if (!st || !st->reachable || val.kind != SymVal::Struct) return;
  Type t = phys_type(val.type);
  if (!t || t->kind != TypeKind::struct_ || !t->struct_decl) return;
  const StructDecl *sd = t->struct_decl;
  for (size_t i = 0; i < val.fields.size() && (int32_t)i < sd->fields.count; ++i) {
    uint32_t fw = 0; bool fsgn = false;
    if (val.fields[i].kind == SymVal::Scalar && scalar_type_info(sd->fields[(int32_t)i].type, &fw, &fsgn))
      st->path_cond = dag.mk_and(st->path_cond, enum_domain_constraint(sd->fields[(int32_t)i].type, val.fields[i].node));
    assume_struct_invariants(val.fields[i], st);
  }
  if (sd->invariants.count == 0) return;
  SsaState inv_st = *st;
  inv_st.locals["self"] = val;
  int saved_depth = inline_depth;
  inline_depth = 1; // suppress trap obligations when assuming preconditions/invariants
  for (const ContractClause &inv : sd->invariants) {
    SymVal c = lower_expr(inv.expr, &inv_st, nullptr, false);
    if (c.kind == SymVal::Scalar && c.width == 1)
      st->path_cond = dag.mk_and(st->path_cond, c.node);
  }
  inline_depth = saved_depth;
}

void VcgCtx::check_struct_invariants(const SymVal &val, SsaState *st, Loc loc, const std::string &ctx_desc) {
  if (!st || !st->reachable) return;
  if (val.kind == SymVal::Optional && !val.fields.empty()) {
    SsaState sub = *st;
    sub.path_cond = dag.mk_and(sub.path_cond, val.node);
    check_struct_invariants(val.fields[0], &sub, loc, ctx_desc);
    return;
  }
  if (val.kind == SymVal::Result && val.fields.size() >= 2) {
    SsaState ok_s = *st, err_s = *st;
    ok_s.path_cond = dag.mk_and(ok_s.path_cond, val.node);
    err_s.path_cond = dag.mk_and(err_s.path_cond, dag.mk_not(val.node));
    check_struct_invariants(val.fields[0], &ok_s, loc, ctx_desc);
    check_struct_invariants(val.fields[1], &err_s, loc, ctx_desc);
    return;
  }
  if (val.kind != SymVal::Struct) return;
  Type t = phys_type(val.type);
  if (!t || t->kind != TypeKind::struct_ || !t->struct_decl) return;
  const StructDecl *sd = t->struct_decl;
  for (const auto &fv : val.fields) check_struct_invariants(fv, st, loc, ctx_desc);
  if (sd->invariants.count == 0) return;
  SsaState inv_st = *st;
  inv_st.locals["self"] = val;
  for (int32_t ci = 0; ci < sd->invariants.count; ++ci) {
    SymVal c = lower_expr(sd->invariants[ci].expr, &inv_st, nullptr, true);
    if (c.kind == SymVal::Scalar && c.width == 1) {
      add_obl(*st, OblKind::struct_invariant, loc, c.node,
              "struct #invariant(" + std::to_string(ci + 1) + ") of '" + to_std(sd->name) + "' at " + ctx_desc);
    }
  }
}

SymVal VcgCtx::default_sym_val(Type t, SsaState *st, Loc loc) {
  t = phys_type(t);
  SymVal v;
  v.type = t;
  if (!t || t == &T_VOID || t->kind == TypeKind::void_) { v.kind = SymVal::Void; return v; }
  uint32_t w = 0; bool sgn = false;
  if (scalar_type_info(t, &w, &sgn)) {
    v.kind = SymVal::Scalar; v.width = w; v.is_signed = sgn; v.node = dag.c_bv(0, w);
    return v;
  }
  if (t->kind == TypeKind::struct_ && t->struct_decl) {
    v.kind = SymVal::Struct;
    for (const Field &f : t->struct_decl->fields) {
      if (f.init) v.fields.push_back(lower_expr(f.init, st, nullptr, false));
      else v.fields.push_back(default_sym_val(f.type, st, loc));
    }
    return v;
  }
  if (t->kind == TypeKind::optional) {
    v.kind = SymVal::Optional; v.node = dag.n_false;
    v.fields.push_back(default_sym_val(t->elem, st, loc));
    return v;
  }
  if (t->kind == TypeKind::result) {
    v.kind = SymVal::Result; v.node = dag.n_true;
    v.fields.push_back(default_sym_val(t->elem, st, loc));
    v.fields.push_back(default_sym_val(t->sum_error, st, loc));
    return v;
  }
  return fresh_sym_val(t, "default", false, true, st, loc);
}

static SymVal unflatten_leaves(Type t, const std::vector<int32_t> &leaf_nodes, size_t *cursor) {
  t = VcgCtx::phys_type(t);
  SymVal v; v.type = t;
  uint32_t w = 0; bool sgn = false;
  if (VcgCtx::scalar_type_info(t, &w, &sgn)) {
    v.kind = SymVal::Scalar; v.width = w; v.is_signed = sgn;
    v.node = (*cursor < leaf_nodes.size()) ? leaf_nodes[(*cursor)++] : -1;
    return v;
  }
  if (t && t->kind == TypeKind::struct_ && t->struct_decl) {
    v.kind = SymVal::Struct;
    for (const Field &f : t->struct_decl->fields)
      v.fields.push_back(unflatten_leaves(f.type, leaf_nodes, cursor));
  }
  return v;
}

static void flatten_leaves(const SymVal &v, std::vector<int32_t> *out) {
  if (v.kind == SymVal::Scalar) out->push_back(v.node);
  else if (v.kind == SymVal::Struct) {
    for (const auto &f : v.fields) flatten_leaves(f, out);
  }
}

SymVal VcgCtx::read_view_elem(const SymVal &view, int32_t idx64, SsaState *st, Loc loc) {
  Type vt = phys_type(view.type);
  Type elem_t = (!vt) ? nullptr : (vt->kind == TypeKind::string_ ? &T_U8 : vt->elem);
  if (view.kind != SymVal::View || !elem_t) {
    mark_unsupported(loc, "unsupported indexed container");
    return SymVal{};
  }
  int32_t phys_idx = dag.mk_bin(PV_BV_ADD, 64, view.offset_node, idx64);
  std::vector<int32_t> leaves;
  bool all_base_arr = true;
  for (int32_t aid : view.base_aids) {
    bool seen_s = false;
    for (const auto &pr : base_select_sites)
      if (pr.first == aid && pr.second == phys_idx) { seen_s = true; break; }
    if (!seen_s) base_select_sites.push_back({aid, phys_idx});
    int32_t cur = (st && (size_t)aid < st->arr_nodes.size() && st->arr_nodes[(size_t)aid] >= 0)
                      ? st->arr_nodes[(size_t)aid]
                      : dag.arr_node(aid);
    if (dag.nodes[(size_t)cur].op != PV_ARR_VAR) all_base_arr = false;
    uint32_t ew = dag.arrs[(size_t)aid].elem_width;
    leaves.push_back(dag.mk_select(ew, cur, phys_idx));
  }
  size_t cur_i = 0;
  SymVal elem = unflatten_leaves(elem_t, leaves, &cur_i);
  // Also assume struct #invariant on initial base elements (even when sibling columns were stored,
  // base_elem from ARR_VAR satisfies the struct's #invariant!).
  if (elem.kind == SymVal::Struct && st) {
    if (all_base_arr) {
      assume_struct_invariants(elem, st);
    } else {
      std::vector<int32_t> base_leaves;
      for (int32_t aid : view.base_aids)
        base_leaves.push_back(dag.mk_select(dag.arrs[(size_t)aid].elem_width, dag.arr_node(aid), phys_idx));
      size_t bc = 0;
      SymVal base_elem = unflatten_leaves(elem_t, base_leaves, &bc);
      assume_struct_invariants(base_elem, st);
    }
  }
  return elem;
}

void VcgCtx::write_view_elem(const SymVal &view, int32_t idx64, const SymVal &val, SsaState *st, Loc loc) {
  if (!st || view.kind != SymVal::View) {
    mark_unsupported(loc, "unsupported slice/array write target");
    return;
  }
  int32_t phys_idx = dag.mk_bin(PV_BV_ADD, 64, view.offset_node, idx64);
  std::vector<int32_t> leaves;
  flatten_leaves(val, &leaves);
  if (leaves.size() != view.base_aids.size()) {
    mark_unsupported(loc, "mismatched slice/array element shape on write");
    return;
  }
  for (size_t i = 0; i < leaves.size(); ++i) {
    int32_t aid = view.base_aids[i];
    if ((size_t)aid >= st->arr_nodes.size()) st->arr_nodes.resize((size_t)aid + 1, dag.arr_node(aid));
    int32_t prev = st->arr_nodes[(size_t)aid];
    uint32_t ew = dag.arrs[(size_t)aid].elem_width;
    if (dag.nodes[(size_t)prev].op == PV_SELECT || prev < 0) prev = dag.arr_node(aid);
    // Avoid redundant self-store `store(A, idx, select(A, idx))` when updating a single struct field!
    if (dag.mk_select(ew, prev, phys_idx) == leaves[i]) continue;
    st->arr_nodes[(size_t)aid] = dag.mk_store(prev, phys_idx, leaves[i]);
    st->store_log.push_back({aid, phys_idx, leaves[i]});
  }
}

#endif  // !COAX_BOOTSTRAP_IMPORTER

}  // namespace coax::prove_detail
