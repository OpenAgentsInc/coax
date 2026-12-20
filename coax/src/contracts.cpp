// Semantic, purity, effect, and old(...) snapshot validation for #requires, #ensures, and #refusal_only.
#include "coax.h"
#include <functional>
#include <set>
#include <unordered_set>

namespace coax {
namespace {

bool contract_type_holds_borrow(Type t, std::set<Type> &seen) {
  if (!t) return true;
  if (t->physical) return contract_type_holds_borrow(t->physical, seen);
  if (t->kind == TypeKind::view || t->kind == TypeKind::string_ || t->kind == TypeKind::void_ || t->kind == TypeKind::invalid)
    return true;
  if (!seen.insert(t).second) return false;
  if (t->kind == TypeKind::array || t->kind == TypeKind::optional)
    return contract_type_holds_borrow(t->elem, seen);
  if (t->kind == TypeKind::result)
    return contract_type_holds_borrow(t->elem, seen) || contract_type_holds_borrow(t->sum_error, seen);
  if (t->kind == TypeKind::struct_ && t->struct_decl) {
    for (const Field &f : t->struct_decl->fields)
      if (contract_type_holds_borrow(f.type, seen)) return true;
  }
  if (t->kind == TypeKind::union_ && t->union_decl) {
    for (const UnionVariant &v : t->union_decl->variants)
      if (v.type && v.type != &T_VOID && contract_type_holds_borrow(v.type, seen)) return true;
  }
  return false;
}

bool contract_holds_borrow(Type t) {
  if (!t || t->kind == TypeKind::param) return false;
  std::set<Type> seen;
  return contract_type_holds_borrow(t, seen);
}

bool contract_borrowed_place(const Expr *e) {
  if (!e) return false;
  if (e->kind == ExprKind::index && e->lhs && e->lhs->type &&
      (e->lhs->type->kind == TypeKind::view || e->lhs->type->kind == TypeKind::string_))
    return true;
  return (e->kind == ExprKind::field || e->kind == ExprKind::index) && contract_borrowed_place(e->lhs);
}

constexpr uint32_t CONTRACT_ALLOWED_EFFECTS = 8u | 16u;  // traps (8) | reads (16); computes is 0

std::string contract_forbidden_effect_names(uint32_t disallowed) {
  static const std::pair<const char *, uint32_t> table[] = {
      {"io", 1u},      {"foreign", 2u},     {"writes", 32u},      {"unsafe", 512u},
      {"clock", 1024u}, {"suspends", 2048u}, {"allocates", 4096u},
  };
  std::string out;
  for (const auto &[name, bit] : table) {
    if (disallowed & bit) {
      if (!out.empty()) out += ", ";
      out += name;
    }
  }
  return out.empty() ? std::string("disallowed capability") : out;
}

uint32_t contract_declared_effects(const ProcDecl *p) {
  if (!p || !p->effect_present || p->pure_decl) return 0;
  uint32_t bits = 0;
  for (const EffectName &name : p->effect_names) {
    const int64_t b = EC_name({name.name.data, name.name.count});
    if (b > 0) bits |= (uint32_t)b;
  }
  return bits;
}

// Finds the first forbidden effect or construct reachable from a contract expression.
struct ContractEffectScan {
  const File *file;
  std::unordered_set<const ProcDecl *> visited_procs;
  std::unordered_set<const StructDecl *> visited_structs;
  std::unordered_set<const Expr *> visited_consts;
  std::string reason;
  Loc witness;

  void fail(Loc loc, const std::string &why) {
    if (!reason.empty()) return;
    reason = why;
    witness = loc;
  }

  void scan_proc(const ProcDecl *callee, Loc call_loc) {
    if (!callee || !reason.empty()) return;
    if (callee->foreign) {
      const uint32_t decl = contract_declared_effects(callee) & ~CONTRACT_ALLOWED_EFFECTS;
      if (decl & ~2u)
        fail(call_loc, "calls #foreign procedure '" + to_std(callee->name) + "' with '" +
                           contract_forbidden_effect_names(decl) + "'");
      else
        fail(call_loc, "calls #foreign procedure '" + to_std(callee->name) + "'");
      return;
    }
    if (callee->effect_present && !callee->pure_decl) {
      const uint32_t disallowed = contract_declared_effects(callee) & ~CONTRACT_ALLOWED_EFFECTS;
      if (disallowed != 0) {
        fail(call_loc, "calls '" + to_std(callee->name) + "' whose #effects allow " +
                           contract_forbidden_effect_names(disallowed));
        return;
      }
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
      if (e->byte_intrinsic == ByteIntrinsic::secure_zero) {
        fail(at, "mutates memory via 'secure_zero'");
        return;
      }
      if (e->proc) scan_proc(e->proc, at);
    }
    if (e->kind == ExprKind::struct_lit && e->type && e->type->kind == TypeKind::struct_ && e->type->struct_decl) {
      const StructDecl *sd = e->type->struct_decl;
      if (visited_structs.insert(sd).second) {
        for (const ContractClause &inv : sd->invariants) scan_expr(inv.expr, at);
      }
    }
    scan_expr(e->lhs, root_loc);
    scan_expr(e->rhs, root_loc);
    scan_expr(e->third, root_loc);
    for (const Expr *a : e->args) scan_expr(a, root_loc);
    for (const FieldInit &f : e->fields) scan_expr(f.value, root_loc);
  }

  void scan_stmt(const Stmt *s, Loc call_loc, const std::string &via) {
    if (!s || !reason.empty()) return;
    if (s->kind == StmtKind::transaction_) {
      fail(call_loc, "enters #transaction via '" + via + "'");
      return;
    }
    if (s->kind == StmtKind::lease_) {
      fail(call_loc, "enters #lease via '" + via + "'");
      return;
    }
    if (s->kind == StmtKind::parallel_for) {
      fail(call_loc, "enters parallel_for ('writes') via '" + via + "'");
      return;
    }
    if (s->kind == StmtKind::var && s->uninit) {
      fail(call_loc, "uses uninitialized '= ---' ('unsafe') via '" + via + "'");
      return;
    }
    if (s->kind == StmtKind::assign && contract_borrowed_place(s->target)) {
      fail(call_loc, "mutates state ('writes') via '" + via + "'");
      return;
    }
    scan_expr(s->expr, call_loc);
    scan_expr(s->expr2, call_loc);
    scan_expr(s->target, call_loc);
    for (const ContractClause &inv : s->invariants) scan_expr(inv.expr, call_loc);
    for (const Stmt *c : s->body) scan_stmt(c, call_loc, via);
    for (const SwitchCase *arm : s->cases) {
      scan_expr(arm->enum_pattern, call_loc);
      scan_stmt(arm->body, call_loc, via);
    }
    scan_stmt(s->then_, call_loc, via);
    scan_stmt(s->else_, call_loc, via);
  }
};

// Checks whether a void procedure can ever trap (directly or through callees).
bool proc_can_trap(const ProcDecl *root, bool wrapping) {
  if (!root) return false;
  std::unordered_set<const ProcDecl *> seen;
  seen.insert(root);
  std::function<bool(const Stmt *)> stmt_traps;
  std::function<bool(const Expr *)> expr_traps = [&](const Expr *e) -> bool {
    if (!e) return false;
    if ((e->own_effects & 2) != 0) return true;
    if (!wrapping && (e->own_effects & 4) != 0) return true;
    if (e->kind == ExprKind::index || e->kind == ExprKind::slice) return true;
    if (e->kind == ExprKind::cast && is_int(e->type) && !e->trunc) return true;
    if (e->kind == ExprKind::binary && is_int(e->type) &&
        (e->op == Tok::slash || e->op == Tok::percent || e->op == Tok::shl || e->op == Tok::shr ||
         (!wrapping && (e->op == Tok::plus || e->op == Tok::minus || e->op == Tok::star))))
      return true;
    if (e->kind == ExprKind::unary && e->op == Tok::bang && e->trunc) return true;
    if (e->kind == ExprKind::unary && e->op == Tok::minus && is_int(e->type) && !wrapping) return true;
    if (e->kind == ExprKind::struct_lit && type_has_struct_invariant(e->type)) return true;
    if (e->kind == ExprKind::call && e->proc) {
      if (e->proc->contracts.count > 0 || type_has_struct_invariant(e->proc->ret)) return true;
      for (int32_t i = 0; i < e->proc->params.count; ++i)
        if (proc_checks_view_param_invariants(e->proc, i)) return true;
      if (e->proc->foreign && (contract_declared_effects(e->proc) & 8u) != 0) return true;
      if (seen.insert(e->proc).second && stmt_traps(e->proc->body)) return true;
    }
    if (expr_traps(e->lhs) || expr_traps(e->rhs) || expr_traps(e->third)) return true;
    for (const Expr *a : e->args)
      if (expr_traps(a)) return true;
    for (const FieldInit &f : e->fields)
      if (expr_traps(f.value)) return true;
    return false;
  };
  stmt_traps = [&](const Stmt *s) -> bool {
    if (!s) return false;
    if (s->kind == StmtKind::assert_ || s->kind == StmtKind::transaction_ || s->invariants.count > 0) return true;
    if ((s->own_effects & 2) != 0 || (!wrapping && (s->own_effects & 4) != 0)) return true;
    if (s->kind == StmtKind::var && !s->expr && !s->uninit && type_has_struct_invariant(s->type)) return true;
    if (expr_traps(s->expr) || expr_traps(s->expr2) || expr_traps(s->target)) return true;
    for (const Stmt *c : s->body)
      if (stmt_traps(c)) return true;
    for (const SwitchCase *arm : s->cases)
      if (expr_traps(arm->enum_pattern) || stmt_traps(arm->body)) return true;
    return stmt_traps(s->then_) || stmt_traps(s->else_);
  };
  return stmt_traps(root->body);
}

bool validate_struct_invariants(const File *file, StructDecl *d, const EmitOptions &opts) {
  if (!d || d->invariants.count == 0) return true;
  bool ok = true;
  const Loc loc = d->invariants[0].loc;
  if (opts.metal) {
    error_at(file->src, loc, "E0377", "struct #invariant clauses are outside the Metal scalar profile",
             "Metal libraries use f32 and bool, if/else and calls; no loops, strings, integers or host calls");
    return false;
  }
  if (opts.quantity_device) {
    error_at(file->src, loc, "E0930", "struct #invariant clauses are not qualified for device output");
    return false;
  }
  for (int32_t ci = 0; ci < d->invariants.count; ++ci) {
    ContractClause &clause = d->invariants[ci];
    if (!clause.expr || clause.expr->type != &T_BOOL) {
      error_at(file->src, clause.expr ? clause.expr->loc : clause.loc, "E0930", "struct #invariant clause requires bool");
      ok = false;
      continue;
    }
    std::function<void(Expr *)> walk_clause = [&](Expr *e) {
      if (!e) return;
      if (e->kind == ExprKind::try_) {
        error_at(file->src, e->loc, "E0930", "'try' is not allowed inside struct #invariant",
                 "inspect Result/optional values with is_ok(...), is_err(...), 'or_else', or '== null'");
        ok = false;
      } else if (e->kind == ExprKind::run) {
        error_at(file->src, e->loc, "E0930", "'#run' is not allowed inside struct #invariant");
        ok = false;
      } else if (e->kind == ExprKind::old_) {
        error_at(file->src, e->loc, "E0930", "old(expr) is not valid inside struct #invariant; inspect fields via 'self'");
        ok = false;
      }
      walk_clause(e->lhs);
      walk_clause(e->rhs);
      walk_clause(e->third);
      for (Expr *a : e->args) walk_clause(a);
      for (FieldInit &f : e->fields) walk_clause(f.value);
    };
    walk_clause(clause.expr);

    ContractEffectScan scan{file};
    scan.scan_expr(clause.expr, Loc{});
    if (!scan.reason.empty()) {
      error_at(file->src, scan.witness.line ? scan.witness : clause.loc, "E0930",
               "struct #invariant on '" + to_std(d->name) +
                   "' exceeds observer effect bound (#effects(computes, reads, traps)): " + scan.reason,
               "keep struct #invariant expressions pure or read-only without state writes, I/O, #foreign, clock, unsafe, #transaction, or #lease");
      ok = false;
    }
  }
  return ok;
}

bool validate_no_uninit_invariants(const File *file, const Stmt *s) {
  if (!s) return true;
  bool ok = true;
  if (s->kind == StmtKind::var && s->uninit && type_has_struct_invariant(s->type)) {
    error_at(file->src, s->loc, "E0930",
             "cannot use uninitialized '= ---' for '" + to_std(s->name) + "' of type '" + std::string(type_name(s->type)) +
                 "' because it enforces struct #invariant(...)",
             "initialize '" + to_std(s->name) + "' with a checked struct literal or default value");
    ok = false;
  }
  for (const Stmt *c : s->body)
    if (!validate_no_uninit_invariants(file, c)) ok = false;
  for (const SwitchCase *arm : s->cases)
    if (arm && !validate_no_uninit_invariants(file, arm->body)) ok = false;
  if (!validate_no_uninit_invariants(file, s->then_)) ok = false;
  if (!validate_no_uninit_invariants(file, s->else_)) ok = false;
  return ok;
}

bool validate_loop_invariants(const File *file, const Stmt *s, const EmitOptions &opts) {
  if (!s) return true;
  bool ok = true;
  if (s->invariants.count > 0) {
    const Loc loc = s->invariants[0].loc;
    if (opts.metal) {
      error_at(file->src, loc, "E0377", "loop #invariant clauses are outside the Metal scalar profile",
               "Metal libraries use f32 and bool, if/else and calls; no loops, strings, integers or host calls");
      return false;
    }
    if (opts.quantity_device) {
      error_at(file->src, loc, "E0934", "loop #invariant clauses are not qualified for device output");
      return false;
    }
    for (int32_t ci = 0; ci < s->invariants.count; ++ci) {
      const ContractClause &clause = s->invariants[ci];
      if (!clause.expr || clause.expr->type != &T_BOOL) {
        error_at(file->src, clause.expr ? clause.expr->loc : clause.loc, "E0934", "loop #invariant clause requires bool");
        ok = false;
        continue;
      }
      std::function<void(const Expr *)> walk_clause = [&](const Expr *e) {
        if (!e) return;
        if (e->kind == ExprKind::try_) {
          error_at(file->src, e->loc, "E0934", "'try' is not allowed inside loop #invariant",
                   "inspect Result/optional values with is_ok(...), is_err(...), 'or_else', or '== null'");
          ok = false;
        } else if (e->kind == ExprKind::run) {
          error_at(file->src, e->loc, "E0934", "'#run' is not allowed inside loop #invariant");
          ok = false;
        } else if (e->kind == ExprKind::old_) {
          error_at(file->src, e->loc, "E0934", "old(expr) is valid only inside procedure #ensures(...)");
          ok = false;
        }
        walk_clause(e->lhs);
        walk_clause(e->rhs);
        walk_clause(e->third);
        for (const Expr *a : e->args) walk_clause(a);
        for (const FieldInit &f : e->fields) walk_clause(f.value);
      };
      walk_clause(clause.expr);

      ContractEffectScan scan{file};
      scan.scan_expr(clause.expr, Loc{});
      if (!scan.reason.empty()) {
        error_at(file->src, scan.witness.line ? scan.witness : clause.loc, "E0934",
                 "loop #invariant exceeds observer effect bound (#effects(computes, reads, traps)): " + scan.reason,
                 "keep loop #invariant expressions pure or read-only without state writes, I/O, #foreign, clock, unsafe, #transaction, or #lease");
        ok = false;
      }
    }
  }
  for (const Stmt *c : s->body)
    if (!validate_loop_invariants(file, c, opts)) ok = false;
  for (const SwitchCase *arm : s->cases)
    if (arm && !validate_loop_invariants(file, arm->body, opts)) ok = false;
  if (!validate_loop_invariants(file, s->then_, opts)) ok = false;
  if (!validate_loop_invariants(file, s->else_, opts)) ok = false;
  return ok;
}

bool validate_proc_contracts(const File *file, ProcDecl *p, const EmitOptions &opts, bool is_template) {
  bool ok = true;
  if (p->prove) {
    const Loc ploc = p->prove_loc.line ? p->prove_loc : p->loc;
    const bool is_dev = opts.metal || opts.cuda || opts.metal_compute || opts.quantity_device;
    const uint32_t decl_bits = contract_declared_effects(p);
#ifndef COAX_BOOTSTRAP_IMPORTER
    const int64_t ct_pv = CT_prove_admit(p->foreign, is_dev, p->effect_present, p->pure_decl, decl_bits);
#endif
    if (p->foreign) {
      error_at(file->src, ploc, "E0934", "#prove cannot be applied to #foreign procedure '" + to_std(p->name) + "'",
               "specify #requires/#ensures contracts on the #foreign declaration and #prove its Coax callers");
      ok = false;
    } else if (is_dev) {
      error_at(file->src, ploc, "E0934", "#prove is not supported on device compilation profiles");
      ok = false;
    } else if (p->effect_present && !p->pure_decl) {
      constexpr uint32_t PROVE_DISALLOWED_EFFECTS = 1u | 2u | 512u | 1024u | 2048u | 4096u;
      const uint32_t bad = decl_bits & PROVE_DISALLOWED_EFFECTS;
      if (bad != 0) {
        error_at(file->src, p->effect_loc.line ? p->effect_loc : ploc, "E0934",
                 "#prove procedure '" + to_std(p->name) + "' cannot declare impure effect(s) " +
                     contract_forbidden_effect_names(bad),
                 "#prove procedures must stay within #effects(computes, reads, writes, traps, borrows)");
        ok = false;
      }
    }
#ifndef COAX_BOOTSTRAP_IMPORTER
    if ((ct_pv == 0) != ok) { fprintf(stderr, "coax: CT_prove_admit lockstep mismatch\n"); abort(); }
#endif
  }
  if (p->contracts.count > 0 || p->refusal_only) {
    const Loc loc = p->contracts.count > 0 ? p->contracts[0].loc : p->loc;
    if (opts.metal) {
      error_at(file->src, loc, "E0377", "procedure contracts are outside the Metal scalar profile",
               "Metal libraries use f32 and bool, if/else and calls; no loops, strings, integers or host calls");
      return false;
    }
    if (opts.quantity_device) {
      error_at(file->src, loc, "E0944", "procedure contracts are not qualified for device output");
      return false;
    }
  }
  if (p->refusal_only) {
    const bool is_main_p = str_eq(p->name, "main");
    const bool is_void_p = (p->ret == &T_VOID);
    const bool can_trap_p = (!p->foreign && !is_main_p && is_void_p) ? proc_can_trap(p, opts.wrapping) : true;
    bool ref_ok = true;
    if (p->foreign) {
      error_at(file->src, p->loc, "E0944", "#refusal_only cannot be applied to #foreign procedure '" + to_std(p->name) + "'",
               "remove #refusal_only from the #foreign declaration");
      ok = false; ref_ok = false;
    } else if (is_main_p) {
      error_at(file->src, p->loc, "E0944", "#refusal_only cannot be applied to 'main'");
      ok = false; ref_ok = false;
    } else if (is_void_p && !can_trap_p) {
      error_at(file->src, p->loc, "E0944",
               "#refusal_only on void procedure '" + to_std(p->name) + "' requires a trapping path",
               "normal void returns already count as committed; remove #refusal_only or trap with #assert");
      ok = false; ref_ok = false;
    }
#ifndef COAX_BOOTSTRAP_IMPORTER
    if ((CT_refusal_only_admit(p->foreign, is_main_p, is_void_p, can_trap_p) == 0) != ref_ok) {
      fprintf(stderr, "coax: CT_refusal_only_admit lockstep mismatch\n"); abort();
    }
#else
    (void)ref_ok;
#endif
  }

  int32_t next_old = 0;
  for (int32_t ci = 0; ci < p->contracts.count; ++ci) {
    ContractClause &clause = p->contracts[ci];
    if (!clause.expr || clause.expr->type != &T_BOOL) {
      error_at(file->src, clause.expr ? clause.expr->loc : clause.loc, "E0944", "contract clause requires bool");
      ok = false;
      continue;
    }

    std::function<void(Expr *, bool)> walk_clause = [&](Expr *e, bool in_old) {
      if (!e) return;
      if (e->kind == ExprKind::try_) {
        error_at(file->src, e->loc, "E0945", "'try' is not allowed inside procedure contracts",
                 "inspect Result/optional values with is_ok(...), is_err(...), 'or_else', or '== null'");
        ok = false;
      } else if (e->kind == ExprKind::run) {
        error_at(file->src, e->loc, "E0945", "'#run' is not allowed inside procedure contracts");
        ok = false;
      } else if (e->kind == ExprKind::old_) {
        if (!clause.ensures || in_old) {
          error_at(file->src, e->loc, "E0945", "old(expr) is valid only directly inside #ensures(...)");
          ok = false;
        } else {
          if (type_is_linear(e->type)) {
            error_at(file->src, e->loc, "E0927",
                     "old(expr) cannot snapshot move-only @linear value of type '" + std::string(type_name(e->type)) + "'",
                     "snapshot non-linear scalar or value fields instead (e.g. old(ticket.slot) or old(ticket.epoch))");
            ok = false;
          } else if (contract_holds_borrow(e->type)) {
            error_at(file->src, e->loc, "E0946",
                     "old(expr) cannot snapshot '" + std::string(type_name(e->type)) +
                         "' because it contains a borrowed view or string",
                     "snapshot owned scalar or value-aggregate expressions instead (e.g. old(view.count) or old(view[i]))");
            ok = false;
          }
          if (!is_template) e->old_index = next_old++;
        }
        walk_clause(e->lhs, true);
        return;
      }
      walk_clause(e->lhs, in_old);
      walk_clause(e->rhs, in_old);
      walk_clause(e->third, in_old);
      for (Expr *a : e->args) walk_clause(a, in_old);
      for (FieldInit &f : e->fields) walk_clause(f.value, in_old);
    };
    walk_clause(clause.expr, false);

    ContractEffectScan scan{file};
    scan.scan_expr(clause.expr, Loc{});
    if (!scan.reason.empty()) {
      error_at(file->src, scan.witness.line ? scan.witness : clause.loc, "E0947",
               std::string(clause.ensures ? "#ensures" : "#requires") + " on '" + to_std(p->name) +
                   "' exceeds observer effect bound (#effects(computes, reads, traps)): " + scan.reason,
               "keep contract expressions pure or read-only without state writes, I/O, #foreign, clock, unsafe, #transaction, or #lease");
      ok = false;
    }
  }
  if (!is_template) p->old_count = next_old;
  return ok;
}

bool type_has_struct_invariant_impl(Type t, std::set<Type> &seen) {
  if (!t) return false;
  if (t->physical) return type_has_struct_invariant_impl(t->physical, seen);
  if (!seen.insert(t).second) return false;
  if (t->kind == TypeKind::struct_ && t->struct_decl) {
    if (t->struct_decl->invariants.count > 0) return true;
    for (const Field &f : t->struct_decl->fields)
      if (type_has_struct_invariant_impl(f.type, seen)) return true;
    return false;
  }
  if (t->kind == TypeKind::array || t->kind == TypeKind::optional)
    return type_has_struct_invariant_impl(t->elem, seen);
  if (t->kind == TypeKind::result)
    return type_has_struct_invariant_impl(t->elem, seen) || type_has_struct_invariant_impl(t->sum_error, seen);
  if (t->kind == TypeKind::union_ && t->union_decl) {
    for (const UnionVariant &v : t->union_decl->variants)
      if (v.type && v.type != &T_VOID && type_has_struct_invariant_impl(v.type, seen)) return true;
  }
  return false;
}

}  // namespace

bool type_has_struct_invariant(Type t) {
  if (!t || t->kind == TypeKind::param || t->kind == TypeKind::view) return false;
  std::set<Type> seen;
  return type_has_struct_invariant_impl(t, seen);
}

bool proc_checks_view_param_invariants(const ProcDecl *p, int32_t param_idx) {
  if (!p || p->foreign || param_idx < 0 || param_idx >= p->params.count) return false;
  Type pt = p->params[param_idx].type;
  if (!pt || pt->kind != TypeKind::view || pt->length != 0) return false;  // length == 1 is `[] const T`
  if (!type_has_struct_invariant(pt->elem)) return false;
  if (p->effect_present && (p->pure_decl || (contract_declared_effects(p) & 32u) == 0)) return false;
  return true;
}

bool contract_admit(File *file, const EmitOptions &opts) {
  if (!file->has_contracts) return true;
  bool ok = true;
  std::unordered_set<const StructDecl *> failed_struct_origins;
  for (StructDecl *d : file->structs) {
    if (d->origin && failed_struct_origins.count(d->origin)) continue;
    if (!validate_struct_invariants(file, d, opts)) {
      ok = false;
      if (d->origin) failed_struct_origins.insert(d->origin);
    }
  }
  std::unordered_set<const ProcDecl *> failed_origins;
  for (ProcDecl *p : file->procs) {
    if (p->origin && failed_origins.count(p->origin)) continue;
    if (!validate_proc_contracts(file, p, opts, false)) {
      ok = false;
      if (p->origin) failed_origins.insert(p->origin);
    }
    if (p->body && !validate_no_uninit_invariants(file, p->body)) {
      ok = false;
      if (p->origin) failed_origins.insert(p->origin);
    }
    if (p->body && !validate_loop_invariants(file, p->body, opts)) {
      ok = false;
      if (p->origin) failed_origins.insert(p->origin);
    }
  }
  for (ProcDecl *gp : file->generics) {
    if (gp && gp->prove && !validate_proc_contracts(file, gp, opts, true)) ok = false;
  }
  for (CheckDecl *c : file->checks) {
    if (c && c->proc && c->proc->body) {
      if (!validate_no_uninit_invariants(file, c->proc->body)) ok = false;
      if (!validate_loop_invariants(file, c->proc->body, opts)) ok = false;
    }
  }
  return ok;
}

}  // namespace coax
