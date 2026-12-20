// Semantic, signature, purity, and floating-point tolerance validation for #ref_of(...).
#include "coax.h"
#include <cmath>
#include <functional>
#include <set>
#include <unordered_set>

namespace coax {
namespace {

constexpr uint32_t REF_OF_ALLOWED_EFFECTS = 8u | 16u | 32u;  // traps (8) | reads (16) | writes (32); computes is 0

std::string ref_of_spelled_name(const RefOfSpec *spec) {
  if (!spec) return "";
  if (spec->module_alias.count > 0) return to_std(spec->module_alias) + "." + to_std(spec->name);
  return to_std(spec->name);
}

bool ref_of_type_contains_float(Type t, std::set<Type> &seen) {
  if (!t) return false;
  if (t->physical) return ref_of_type_contains_float(t->physical, seen);
  if (t->kind == TypeKind::floating || t->kind == TypeKind::untyped_float) return true;
  if (!seen.insert(t).second) return false;
  if (t->kind == TypeKind::array || t->kind == TypeKind::view || t->kind == TypeKind::optional)
    return ref_of_type_contains_float(t->elem, seen);
  if (t->kind == TypeKind::result)
    return ref_of_type_contains_float(t->elem, seen) || ref_of_type_contains_float(t->sum_error, seen);
  if (t->kind == TypeKind::struct_ && t->struct_decl) {
    for (const Field &f : t->struct_decl->fields)
      if (ref_of_type_contains_float(f.type, seen)) return true;
  }
  if (t->kind == TypeKind::union_ && t->union_decl) {
    for (const UnionVariant &v : t->union_decl->variants)
      if (v.type && v.type != &T_VOID && ref_of_type_contains_float(v.type, seen)) return true;
  }
  return false;
}

bool ref_of_type_has_float(Type t) {
  std::set<Type> seen;
  return ref_of_type_contains_float(t, seen);
}

bool ref_of_param_readonly_view(const Param &prm) {
  if (!prm.type || prm.type->kind != TypeKind::view) return false;
  return prm.type->length != 0 || (prm.type_expr && prm.type_expr->read_only);
}

const Expr *ref_of_root_ident(const Expr *e) {
  while (e && (e->kind == ExprKind::index || e->kind == ExprKind::field || e->kind == ExprKind::slice)) e = e->lhs;
  return (e && e->kind == ExprKind::ident && !e->constant) ? e : nullptr;
}

bool ref_of_prim_view_arg_readonly(const ProcDecl *p, int32_t k) {
  if (!p) return false;
  if (is_vec4_load_primitive(p)) return k == 0;
  if (str_eq(p->name, "cu_mma_bf16_16x8x16")) return k == 0 || k == 1;
  if (str_eq(p->name, "am_matmul_bf16") || str_eq(p->name, "am_matmul_bf16_x16") || str_eq(p->name, "am_matmul_iq4") ||
      str_eq(p->name, "am_matmul_iq4_bf16") || str_eq(p->name, "am_matmul_q4k_bf16") || str_eq(p->name, "am_matmul_q6k_bf16") ||
      str_eq(p->name, "am_matmul_q4s4_bf16") || str_eq(p->name, "am_matmul_q6s4_bf16"))
    return k == 8 || k == 9;
  if (str_eq(p->name, "am_matmul_iq4s_bf16") || str_eq(p->name, "am_matmul_q8s_bf16"))
    return k == 8 || k == 9 || k == 10;
  if (str_eq(p->name, "am_matmul_i8_i4_gk32") || str_eq(p->name, "am_matmul_i8_ui4_gk32") ||
      str_eq(p->name, "am_matmul_i8_i4_gk128") || str_eq(p->name, "am_matmul_i8_ui4_gk128"))
    return k >= 8 && k <= 13;
  if (str_eq(p->name, "am_matmul_i8_i8_gk32") || str_eq(p->name, "am_matmul_i8_i8_gk128"))
    return k >= 8 && k <= 11;
  if (str_eq(p->name, "am_moe_matmul_i8_i4") || str_eq(p->name, "am_moe_matmul_i8_ui4"))
    return k >= 11 && k <= 16;
  if (str_eq(p->name, "am_matmul_f16_tile") || str_eq(p->name, "am_matmul_bf16_tile"))
    return k == 13 || k == 14;
  return false;
}

// Conservative check for whether view parameter `param_idx` of `root_proc` may be mutated
// directly, via slice alias, or by passing it to a callee parameter that may be mutated.
bool ref_of_param_may_write(const ProcDecl *root_proc, int32_t param_idx, std::set<std::pair<const ProcDecl *, int32_t>> &visiting) {
  if (!root_proc || param_idx < 0 || param_idx >= root_proc->params.count) return false;
  const Param &prm = root_proc->params[param_idx];
  if (!prm.type || prm.type->kind != TypeKind::view || ref_of_param_readonly_view(prm)) return false;
  if (!visiting.insert({root_proc, param_idx}).second) return false;
  if (is_device_primitive(root_proc)) {
    return !ref_of_prim_view_arg_readonly(root_proc, param_idx);
  }
  if (!root_proc->body) return false;

  std::unordered_set<std::string> aliases;
  aliases.insert(to_std(prm.name));

  // Fixed-point alias propagation for local view slices (`s := out[..];`).
  bool changed = true;
  while (changed) {
    changed = false;
    std::function<void(const Stmt *)> scan_alias = [&](const Stmt *s) {
      if (!s) return;
      if (s->kind == StmtKind::var && s->expr && s->type && s->type->kind == TypeKind::view) {
        if (const Expr *r = ref_of_root_ident(s->expr)) {
          if (aliases.count(to_std(r->text)) && aliases.insert(to_std(s->name)).second) changed = true;
        }
      } else if (s->kind == StmtKind::assign && s->target && s->target->kind == ExprKind::ident && s->expr &&
                 s->target->type && s->target->type->kind == TypeKind::view) {
        if (const Expr *r = ref_of_root_ident(s->expr)) {
          if (aliases.count(to_std(r->text)) && aliases.insert(to_std(s->target->text)).second) changed = true;
        }
      }
      for (const Stmt *c : s->body) scan_alias(c);
      scan_alias(s->then_);
      scan_alias(s->else_);
      for (const SwitchCase *arm : s->cases) scan_alias(arm->body);
    };
    scan_alias(root_proc->body);
  }

  std::function<bool(const Expr *)> expr_writes = [&](const Expr *e) -> bool {
    if (!e) return false;
    if (e->kind == ExprKind::call) {
      if (e->byte_intrinsic == ByteIntrinsic::secure_zero && e->args.count == 1) {
        if (const Expr *r = ref_of_root_ident(e->args[0]))
          if (aliases.count(to_std(r->text))) return true;
      }
      if (e->proc) {
        for (int32_t k = 0; k < e->args.count && k < e->proc->params.count; k++) {
          if (const Expr *r = ref_of_root_ident(e->args[k])) {
            if (aliases.count(to_std(r->text)) && ref_of_param_may_write(e->proc, k, visiting)) return true;
          }
        }
      }
    }
    if (expr_writes(e->lhs) || expr_writes(e->rhs) || expr_writes(e->third)) return true;
    for (const Expr *a : e->args)
      if (expr_writes(a)) return true;
    for (const FieldInit &f : e->fields)
      if (expr_writes(f.value)) return true;
    return false;
  };

  std::function<bool(const Stmt *)> stmt_writes = [&](const Stmt *s) -> bool {
    if (!s) return false;
    if (s->kind == StmtKind::assign && s->target && s->target->kind != ExprKind::ident) {
      if (const Expr *r = ref_of_root_ident(s->target))
        if (aliases.count(to_std(r->text))) return true;
    }
    if (expr_writes(s->expr) || expr_writes(s->expr2) || expr_writes(s->target)) return true;
    for (const Stmt *c : s->body)
      if (stmt_writes(c)) return true;
    if (stmt_writes(s->then_) || stmt_writes(s->else_)) return true;
    for (const SwitchCase *arm : s->cases)
      if (expr_writes(arm->enum_pattern) || stmt_writes(arm->body)) return true;
    return false;
  };

  return stmt_writes(root_proc->body);
}

bool ref_of_has_float_output(const ProcDecl *p, const ProcDecl *target) {
  if (ref_of_type_has_float(p->ret)) return true;
  bool any_output = p->ret != &T_VOID;
  bool written_float = false;
  bool any_writable_float_view = false;
  for (int32_t i = 0; i < p->params.count; i++) {
    const Param &prm = p->params[i];
    if (!prm.type || prm.type->kind != TypeKind::view || ref_of_param_readonly_view(prm)) continue;
    const bool elem_fp = ref_of_type_has_float(prm.type->elem);
    if (elem_fp) any_writable_float_view = true;
    std::set<std::pair<const ProcDecl *, int32_t>> vis1, vis2;
    const bool w = ref_of_param_may_write(p, i, vis1) || (target && ref_of_param_may_write(target, i, vis2));
    if (w) {
      any_output = true;
      if (elem_fp) written_float = true;
    }
  }
  if (written_float) return true;
  // If neither procedure has any return value or syntactic slice write (e.g. an empty stub body),
  // fall back to whether the signature exposes any writable floating-point view.
  const bool cpp_res = !any_output && any_writable_float_view;
#ifndef COAX_BOOTSTRAP_IMPORTER
  if (RO_has_float_output(p->ret == &T_VOID, false, any_output && p->ret == &T_VOID, false, any_writable_float_view) != cpp_res) {
    fprintf(stderr, "coax: RO_has_float_output lockstep mismatch\n"); abort();
  }
#endif
  return cpp_res;
}

bool is_relaxed_fp_device_primitive(const ProcDecl *p) {
  if (!p) return false;
  if (str_eq(p->name, "am_simd_sum")) return true;
  if (!is_device_primitive(p)) return false;
  // Exclude bit-exact / non-FP-accumulating primitives (integer dots, bit scans, vector loads, f16 bit unpack, zero/spill/barriers).
  if (str_eq(p->name, "cu_dp4a") || str_eq(p->name, "cu_ffs") || str_eq(p->name, "cu_popc") ||
      str_eq(p->name, "cu_f16_to_f32") || str_eq(p->name, "cu_f16_pair_to_f32") || is_cu_ldg_primitive(p) ||
      is_shfl_primitive(p) || str_eq(p->name, "am_load_u32x4") || str_eq(p->name, "am_dot_s8x4") ||
      str_eq(p->name, "am_dot_s8x4_u4_pair") || str_eq(p->name, "am_dot_s8x4_i4_pair") ||
      str_eq(p->name, "am_simd_xor_f32") || str_eq(p->name, "am_simd_xor_s32") ||
      str_eq(p->name, "am_sg_spill_64x32") || str_eq(p->name, "am_sg_zero_64x32") ||
      str_eq(p->name, "am_grid_barrier"))
    return false;
  return true;
}

bool proc_reaches_relaxed_fp_primitive(const ProcDecl *root) {
  if (!root) return false;
  if (is_relaxed_fp_device_primitive(root)) return true;
  std::unordered_set<const ProcDecl *> seen;
  seen.insert(root);
  std::function<bool(const Stmt *)> walk_s;
  std::function<bool(const Expr *)> walk_e = [&](const Expr *e) -> bool {
    if (!e) return false;
    if (e->kind == ExprKind::call && e->proc) {
      if (is_relaxed_fp_device_primitive(e->proc)) return true;
      if (!is_device_primitive(e->proc) && e->proc->body && seen.insert(e->proc).second && walk_s(e->proc->body)) return true;
    }
    if (walk_e(e->lhs) || walk_e(e->rhs) || walk_e(e->third)) return true;
    for (const Expr *a : e->args)
      if (walk_e(a)) return true;
    for (const FieldInit &f : e->fields)
      if (walk_e(f.value)) return true;
    return false;
  };
  walk_s = [&](const Stmt *s) -> bool {
    if (!s) return false;
    if (walk_e(s->expr) || walk_e(s->expr2) || walk_e(s->target)) return true;
    for (const Stmt *c : s->body)
      if (walk_s(c)) return true;
    if (walk_s(s->then_) || walk_s(s->else_)) return true;
    for (const SwitchCase *arm : s->cases)
      if (walk_e(arm->enum_pattern) || walk_s(arm->body)) return true;
    return false;
  };
  return walk_s(root->body);
}

std::string ref_of_forbidden_effect_names(uint32_t disallowed) {
  static const std::pair<const char *, uint32_t> table[] = {
      {"io", 1u}, {"foreign", 2u}, {"unsafe", 512u}, {"clock", 1024u}, {"suspends", 2048u}, {"allocates", 4096u},
  };
  std::string out;
  for (const auto &[name, bit] : table) {
    if (disallowed & bit) {
      if (!out.empty()) out += ", ";
      out += name;
    }
  }
  return out;
}

uint32_t ref_of_explicit_disallowed_effects(const ProcDecl *p) {
  if (!p || !p->effect_present || p->pure_decl) return 0;
  uint32_t bits = 0;
  for (const EffectName &name : p->effect_names) {
    if (str_eq(name.name, "all")) continue;  // #effects(all) is checked by concrete transitive body inspection below
    const int64_t b = EC_name({name.name.data, name.name.count});
    if (b > 0) bits |= (uint32_t)b;
  }
  return bits & ~REF_OF_ALLOWED_EFFECTS;
}

struct RefTwinPurityScan {
  std::unordered_set<const ProcDecl *> visited_procs;
  std::unordered_set<const Expr *> visited_consts;
  std::string reason;
  Loc witness;

  void fail(Loc loc, const std::string &why) {
    if (!reason.empty()) return;
    reason = why;
    witness = loc;
  }

  void scan_proc(const ProcDecl *callee, Loc call_loc, bool is_root) {
    if (!callee || !reason.empty()) return;
    if (callee->foreign) {
      fail(call_loc, (is_root ? "reference twin '" : "calls #foreign procedure '") + to_std(callee->name) +
                         (is_root ? "' is declared #foreign" : "'"));
      return;
    }
    if (is_device_primitive(callee) || str_eq(callee->name, "am_simd_sum") || str_eq(callee->name, "am_simd_max")) {
      fail(call_loc, (is_root ? "reference twin '" : "calls device primitive '") + to_std(callee->name) +
                         (is_root ? "' is a target device primitive" : "'"));
      return;
    }
    const uint32_t disallowed = ref_of_explicit_disallowed_effects(callee);
    if (disallowed != 0) {
      fail(call_loc, (is_root ? "reference twin '" : "calls '") + to_std(callee->name) + "' declaring disallowed #effects(" +
                         ref_of_forbidden_effect_names(disallowed) + ")");
      return;
    }
    if (!callee->body) {
      fail(call_loc, "procedure '" + to_std(callee->name) + "' has no portable Coax body");
      return;
    }
    if (!visited_procs.insert(callee).second) return;
    for (const ContractClause &c : callee->contracts) scan_expr(c.expr, call_loc);
    scan_stmt(callee->body, call_loc, to_std(callee->name));
  }

  void scan_expr(const Expr *e, Loc root_loc) {
    if (!e || !reason.empty()) return;
    const Loc at = root_loc.line ? root_loc : e->loc;
    if (e->kind == ExprKind::ident && e->constant && e->constant->expr) {
      if (visited_consts.insert(e->constant->expr).second) scan_expr(e->constant->expr, at);
      return;
    }
    if (e->kind == ExprKind::call) {
      if (e->builtin_print) {
        fail(at, "performs I/O via 'print'");
        return;
      }
      if (e->proc) scan_proc(e->proc, at, false);
    }
    scan_expr(e->lhs, root_loc);
    scan_expr(e->rhs, root_loc);
    scan_expr(e->third, root_loc);
    for (const Expr *a : e->args) scan_expr(a, root_loc);
    for (const FieldInit &f : e->fields) scan_expr(f.value, root_loc);
  }

  void scan_stmt(const Stmt *s, Loc call_loc, const std::string &via) {
    if (!s || !reason.empty()) return;
    const Loc at = call_loc.line ? call_loc : s->loc;
    if (s->kind == StmtKind::transaction_) {
      fail(at, "enters #transaction via '" + via + "'");
      return;
    }
    if (s->kind == StmtKind::lease_) {
      fail(at, "enters #lease via '" + via + "'");
      return;
    }
    if (s->kind == StmtKind::parallel_for) {
      fail(at, "enters parallel_for via '" + via + "'");
      return;
    }
    if (s->kind == StmtKind::var && s->uninit) {
      fail(at, "uses uninitialized '= ---' ('unsafe') via '" + via + "'");
      return;
    }
    scan_expr(s->expr, call_loc);
    scan_expr(s->expr2, call_loc);
    scan_expr(s->target, call_loc);
    for (const Stmt *c : s->body) scan_stmt(c, call_loc, via);
    for (const SwitchCase *arm : s->cases) {
      scan_expr(arm->enum_pattern, call_loc);
      scan_stmt(arm->body, call_loc, via);
    }
    scan_stmt(s->then_, call_loc, via);
    scan_stmt(s->else_, call_loc, via);
  }
};

bool validate_proc_ref_of(const File *file, ProcDecl *p, const EmitOptions &opts) {
  RefOfSpec *spec = p->ref_of;
  if (!spec) return true;
  if (p->foreign) {
    error_at(file->src, spec->loc, "E0714",
             "#ref_of cannot be applied to #foreign procedure '" + to_std(p->name) + "'",
             "apply #ref_of to a Coax procedure with a specialized body");
    return false;
  }
  if (str_eq(p->name, "main")) {
    error_at(file->src, spec->loc, "E0714", "#ref_of cannot be applied to 'main'");
    return false;
  }
  uint64_t abs_bits = 0, rel_bits = 0;
  memcpy(&abs_bits, &spec->abs_tol, sizeof abs_bits);
  memcpy(&rel_bits, &spec->rel_tol, sizeof rel_bits);
  const bool tol_ok = std::isfinite(spec->abs_tol) && spec->abs_tol >= 0.0 && std::isfinite(spec->rel_tol) && spec->rel_tol >= 0.0;
#ifndef COAX_BOOTSTRAP_IMPORTER
  if ((RO_tol_bits_valid(abs_bits) && RO_tol_bits_valid(rel_bits)) != tol_ok) {
    fprintf(stderr, "coax: RO_tol_bits_valid lockstep mismatch\n"); abort();
  }
#else
  (void)abs_bits; (void)rel_bits;
#endif
  if (!tol_ok) {
    error_at(file->src, spec->loc, "E0714", "#ref_of tolerance must be finite and non-negative");
    return false;
  }

  ProcDecl *target = spec->target;
  if (!target) {
    const std::string spelled = ref_of_spelled_name(spec);
    for (const ProcDecl *g : file->generics) {
      if (str_eq(g->name, spec->name.data)) {
        error_at(file->src, spec->target_loc, "E0714",
                 "#ref_of reference twin '" + spelled + "' cannot be a generic procedure",
                 "declare a concrete scalar reference procedure");
        return false;
      }
    }
    error_at(file->src, spec->target_loc, "E0714",
             "unknown #ref_of reference twin '" + spelled + "'",
             "name a declared scalar reference procedure with an identical signature");
    return false;
  }
  if (target->generic || target->origin) {
    error_at(file->src, spec->target_loc, "E0714",
             "#ref_of reference twin '" + to_std(target->name) + "' cannot be a generic procedure",
             "declare a concrete scalar reference procedure");
    return false;
  }
  if (target == p) {
    error_at(file->src, spec->target_loc, "E0714",
             "procedure '" + to_std(p->name) + "' cannot declare #ref_of to itself",
             "pair the specialized procedure with a separate scalar reference procedure");
    return false;
  }
  if (target->ref_of) {
    error_at(file->src, spec->target_loc, "E0714",
             "chained #ref_of is not allowed: '" + to_std(target->name) + "' itself declares #ref_of",
             "point #ref_of directly at the base scalar reference procedure");
    return false;
  }

  if (p->params.count != target->params.count) {
    error_at(file->src, spec->target_loc, "E0714",
             "#ref_of parameter count mismatch: '" + to_std(p->name) + "' takes " + std::to_string(p->params.count) +
                 ", but '" + to_std(target->name) + "' takes " + std::to_string(target->params.count));
    return false;
  }
  for (int32_t i = 0; i < p->params.count; i++) {
    const Param &a = p->params[i];
    const Param &b = target->params[i];
    if (a.type != b.type || ref_of_param_readonly_view(a) != ref_of_param_readonly_view(b)) {
      error_at(file->src, spec->target_loc, "E0714",
               "#ref_of parameter " + std::to_string(i + 1) + " mismatch: '" + to_std(p->name) + "' has '" +
                   std::string(type_name(a.type)) + "', but '" + to_std(target->name) + "' has '" +
                   std::string(type_name(b.type)) + "'");
      return false;
    }
  }
  if (p->ret != target->ret) {
    error_at(file->src, spec->target_loc, "E0714",
             "#ref_of return type mismatch: '" + to_std(p->name) + "' returns '" + std::string(type_name(p->ret)) +
                 "', but '" + to_std(target->name) + "' returns '" + std::string(type_name(target->ret)) + "'");
    return false;
  }

  RefTwinPurityScan purity;
  purity.scan_proc(target, Loc{}, true);
  if (!purity.reason.empty()) {
    error_at(file->src, purity.witness.line ? purity.witness : spec->target_loc, "E0715",
             "#ref_of reference twin '" + to_std(target->name) + "' for '" + to_std(p->name) +
                 "' exceeds pure portable bound (#effects(computes, reads, writes, traps)): " + purity.reason,
             "keep #ref_of reference twins portable without #foreign, I/O, clock, '= ---', #transaction, #lease, or device primitives");
    return false;
  }

  const bool has_tol = spec->has_ulp || spec->has_abs_tol || spec->has_rel_tol;
  const bool fp_out = ref_of_has_float_output(p, target);
  if (has_tol && !fp_out) {
    error_at(file->src, spec->loc, "E0714",
             "#ref_of on '" + to_std(p->name) + "' specifies floating-point tolerance, but it has no floating-point return or writable output",
             "remove ulp/abs_tol/rel_tol; integer, boolean, and byte outputs are verified bit-exact");
    return false;
  }
  if (fp_out && !has_tol) {
    const bool relaxed_gpu_profile = (opts.cuda || opts.metal_compute) && opts.optimization >= 1;
    const bool relaxed_tensor_prim = proc_reaches_relaxed_fp_primitive(p);
    if (relaxed_gpu_profile || relaxed_tensor_prim) {
      error_at(file->src, spec->loc, "E0716",
               "floating-point #ref_of procedure '" + to_std(p->name) +
                   "' under relaxed GPU fast-math or non-IEEE tensor/MMA accumulation requires an explicit tolerance",
               "specify ulp = N, abs_tol = A, and/or rel_tol = R in #ref_of(...)");
      return false;
    }
  }
  return true;
}

}  // namespace

bool ref_of_admit(File *file, const EmitOptions &opts) {
  if (!file->has_ref_of) return true;
  bool ok = true;
  for (ProcDecl *g : file->generics) {
    if (g->ref_of) {
      error_at(file->src, g->ref_of->loc, "E0714",
               "#ref_of cannot be applied to generic procedure '" + to_std(g->name) + "'",
               "apply #ref_of to concrete procedures");
      ok = false;
    }
  }
  for (ProcDecl *p : file->procs) {
    if (p->origin || !p->ref_of) continue;
    if (!validate_proc_ref_of(file, p, opts)) ok = false;
  }
  return ok;
}

}  // namespace coax
