// Concrete counterexample value decoder and runnable `#test` reproducer emitter (`E0935`/`E0936`).

namespace coax::prove_detail {

#ifndef COAX_BOOTSTRAP_IMPORTER

struct ModelData {
  std::unordered_map<int32_t, uint64_t> var_bits;
  std::map<std::pair<int32_t, uint64_t>, uint64_t> arr_reads;

  uint64_t get_var(int32_t vid) const {
    auto it = var_bits.find(vid);
    return it != var_bits.end() ? it->second : 0;
  }
  uint64_t eval_simple_node(const IrDag &dag, int32_t nid) const {
    if (nid < 0 || (size_t)nid >= dag.nodes.size()) return 0;
    const auto &nd = dag.nodes[(size_t)nid];
    if (nd.op == PV_CONST) return nd.imm & bv_mask(nd.width);
    if (nd.op == PV_VAR) return get_var((int32_t)nd.a) & bv_mask(nd.width);
    return 0;
  }
  bool lookup_arr(int32_t aid, uint64_t idx, uint64_t *out) const {
    auto it = arr_reads.find({aid, idx});
    if (it == arr_reads.end()) return false;
    *out = it->second;
    return true;
  }
};

static std::string format_scalar_coax(Type t, uint64_t bits, uint32_t w, bool is_signed) {
  t = VcgCtx::phys_type(t);
  bits &= bv_mask(w);
  if (t == &T_BOOL || (t && t->kind == TypeKind::bool_) || w == 1) return (bits & 1u) ? "true" : "false";
  if (t && t->kind == TypeKind::enum_ && t->enum_decl) {
    for (const EnumMember &m : t->enum_decl->members) {
      if ((m.bits & bv_mask(w)) == bits) return to_std(t->enum_decl->name) + "." + to_std(m.name);
    }
    return "cast,trunc(" + to_std(t->enum_decl->name) + ") " + std::to_string(bits);
  }
  if (is_signed) {
    int64_t sv = bv_sext_s64(bits, w);
    if (sv == INT64_MIN) return "(-9223372036854775807 - 1)";
    if (w < 64 && sv == -(int64_t(1) << (w - 1)))
      return "cast(" + (t ? t->name : std::string("s64")) + ") (" + std::to_string(sv + 1) + " - 1)";
    return std::to_string(sv);
  }
  return std::to_string(bits);
}

static std::string format_sym_value(const IrDag &dag, const ModelData &mdl, const SymVal &v) {
  Type t = VcgCtx::phys_type(v.type);
  if (v.kind == SymVal::Scalar) {
    uint64_t bits = mdl.eval_simple_node(dag, v.node);
    return format_scalar_coax(t, bits, v.width, v.is_signed);
  }
  if (v.kind == SymVal::Struct && t && t->kind == TypeKind::struct_ && t->struct_decl) {
    std::string out = to_std(t->struct_decl->name) + ".{";
    for (size_t i = 0; i < v.fields.size() && (int32_t)i < t->struct_decl->fields.count; ++i) {
      if (i > 0) out += ", ";
      out += to_std(t->struct_decl->fields[(int32_t)i].name) + " = " + format_sym_value(dag, mdl, v.fields[i]);
    }
    out += "}";
    return out;
  }
  if (v.kind == SymVal::Optional && !v.fields.empty()) {
    uint64_t has_b = mdl.eval_simple_node(dag, v.node) & 1u;
    if (!has_b) return "null";
    return "some(" + format_sym_value(dag, mdl, v.fields[0]) + ")";
  }
  if (v.kind == SymVal::Result && v.fields.size() >= 2 && t) {
    uint64_t ok_b = mdl.eval_simple_node(dag, v.node) & 1u;
    if (ok_b) {
      if (t->elem == &T_VOID) return t->name + ".{ok}";
      return t->name + ".{ok = " + format_sym_value(dag, mdl, v.fields[0]) + "}";
    }
    return t->name + ".{err = " + format_sym_value(dag, mdl, v.fields[1]) + "}";
  }
  return "0";
}

static SymVal reconstruct_elem_at(VcgCtx &ctx, const ModelData &mdl, Type elem_t,
                                  const std::vector<int32_t> &base_aids, uint64_t idx, uint64_t filler_byte = 0) {
  elem_t = VcgCtx::phys_type(elem_t);
  // Start from valid default value so unwitnessed struct fields satisfy default invariants (e.g. rate_limit = 8, active = true):
  SsaState dummy;
  dummy.path_cond = ctx.dag.n_true;
  SymVal def = ctx.default_sym_val(elem_t, &dummy, Loc{});
  std::vector<int32_t> def_leaves;
  flatten_leaves(def, &def_leaves);
  std::vector<int32_t> const_leaves;
  for (size_t c = 0; c < base_aids.size(); ++c) {
    int32_t aid = base_aids[c];
    uint32_t ew = ctx.dag.arrs[(size_t)aid].elem_width;
    uint64_t rbits = 0;
    if (mdl.lookup_arr(aid, idx, &rbits)) {
      const_leaves.push_back(ctx.dag.c_bv(rbits, ew));
    } else if (c < def_leaves.size()) {
      if (filler_byte != 0 && (!elem_t || elem_t->kind != TypeKind::struct_))
        const_leaves.push_back(ctx.dag.c_bv(filler_byte, ew));
      else
        const_leaves.push_back(def_leaves[c]);
    } else {
      const_leaves.push_back(ctx.dag.c_bv(0, ew));
    }
  }
  size_t cur = 0;
  return unflatten_leaves(elem_t, const_leaves, &cur);
}

static void format_counterexample(VcgCtx &ctx, const ProcDecl *p, const std::vector<std::pair<Param, SymVal>> &params,
                                  const ModelData &mdl, std::string *bindings_out, std::string *test_out) {
  std::string binds;
  std::string snippet = "#test \"counterexample: " + to_std(p->name) + "\" {\n";
  std::string call_args;

  for (size_t i = 0; i < params.size(); ++i) {
    const Param &prm = params[i].first;
    const SymVal &sv = params[i].second;
    const std::string pname = to_std(prm.name);
    Type pt = VcgCtx::phys_type(prm.type);
    if (i > 0) { binds += ", "; call_args += ", "; }

    if (sv.kind == SymVal::View && pt) {
      Type elem_t = (pt->kind == TypeKind::string_) ? &T_U8 : pt->elem;
      int64_t len = (int64_t)mdl.eval_simple_node(ctx.dag, sv.count_node);
      if (len < 0) len = 0;
      std::string elem_tname = elem_t ? elem_t->name : "u8";
      if (len == 0) {
        binds += pname + " = []" + elem_tname + " (count = 0)";
        snippet += "  buf_" + pname + ": [1] " + elem_tname + ";\n";
        snippet += "  " + pname + " := buf_" + pname + "[0..<0];\n";
        call_args += (pt->kind == TypeKind::string_) ? "cast(string) " + pname : pname;
      } else if (len <= 64) {
        std::string arr_lit = "[" + std::to_string(len) + "] " + elem_tname + ".[";
        uint64_t filler = 0;
        for (const auto &oprm : params) {
          if (oprm.second.kind == SymVal::Scalar && oprm.second.width <= 64 &&
              mdl.eval_simple_node(ctx.dag, oprm.second.node) == 0) {
            filler = 1;
            break;
          }
        }
        for (int64_t k = 0; k < len; ++k) {
          if (k > 0) arr_lit += ", ";
          SymVal el = reconstruct_elem_at(ctx, mdl, elem_t, sv.base_aids, (uint64_t)k, filler);
          arr_lit += format_sym_value(ctx.dag, mdl, el);
        }
        arr_lit += "]";
        if (len <= 8) binds += pname + " = " + arr_lit;
        else binds += pname + ".count = " + std::to_string(len);
        if (pt->kind == TypeKind::array) {
          snippet += "  " + pname + " := " + arr_lit + ";\n";
          call_args += pname;
        } else {
          snippet += "  buf_" + pname + " := " + arr_lit + ";\n";
          snippet += "  " + pname + " := buf_" + pname + "[..];\n";
          call_args += (pt->kind == TypeKind::string_) ? "cast(string) " + pname : pname;
        }
      } else {
        binds += pname + ".count = " + std::to_string(len);
        int64_t alloc_len = std::min<int64_t>(len, 4096);
        snippet += "  buf_" + pname + ": [" + std::to_string(alloc_len) + "] " + elem_tname + ";\n";
        for (const auto &[ak, vbits] : mdl.arr_reads) {
          for (size_t c = 0; c < sv.base_aids.size(); ++c) {
            if (ak.first == sv.base_aids[c]) {
              const auto &am = ctx.dag.arrs[(size_t)ak.first];
              binds += ", " + am.param_name + "[" + std::to_string((int64_t)ak.second) + "] = " +
                       format_scalar_coax(am.elem_type, vbits, am.elem_width, am.elem_signed);
              if ((int64_t)ak.second >= 0 && (int64_t)ak.second < alloc_len && sv.base_aids.size() == 1) {
                snippet += "  buf_" + pname + "[" + std::to_string((int64_t)ak.second) + "] = " +
                           format_scalar_coax(am.elem_type, vbits, am.elem_width, am.elem_signed) + ";\n";
              }
            }
          }
        }
        snippet += "  " + pname + " := buf_" + pname + "[..];\n";
        call_args += (pt->kind == TypeKind::string_) ? "cast(string) " + pname : pname;
      }
    } else {
      std::string val_s = format_sym_value(ctx.dag, mdl, sv);
      binds += pname + " = " + val_s;
      snippet += "  " + pname + ": " + (prm.type ? prm.type->name : std::string("int")) + " = " + val_s + ";\n";
      call_args += pname;
    }
  }

  if (p->ret == &T_VOID) snippet += "  " + to_std(p->name) + "(" + call_args + ");\n}";
  else snippet += "  _ = " + to_std(p->name) + "(" + call_args + ");\n}";

  *bindings_out = std::move(binds);
  *test_out = std::move(snippet);
}

#endif  // !COAX_BOOTSTRAP_IMPORTER

}  // namespace coax::prove_detail
