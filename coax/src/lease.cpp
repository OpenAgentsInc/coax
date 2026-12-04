// Compile-time region, escape, and conflict checker for scoped #lease blocks (S3a).
#include "coax.h"
#include <algorithm>
#include <functional>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace coax {
namespace {

bool lease_type_holds_borrow(Type t, std::set<Type> &seen) {
  if (!t || !seen.insert(t).second) return false;
  if (t->kind == TypeKind::view || t->kind == TypeKind::string_) return true;
  if (t->kind == TypeKind::array || t->kind == TypeKind::optional) return lease_type_holds_borrow(t->elem, seen);
  if (t->kind == TypeKind::result) return lease_type_holds_borrow(t->elem, seen) || lease_type_holds_borrow(t->sum_error, seen);
  if (t->kind == TypeKind::struct_ && t->struct_decl) {
    for (const Field &f : t->struct_decl->fields)
      if (lease_type_holds_borrow(f.type, seen)) return true;
  }
  if (t->kind == TypeKind::union_ && t->union_decl) {
    for (const UnionVariant &v : t->union_decl->variants)
      if (lease_type_holds_borrow(v.type, seen)) return true;
  }
  return false;
}

bool lease_holds_borrow(Type t) {
  std::set<Type> seen;
  return lease_type_holds_borrow(t, seen);
}

std::string lease_root_ident(const Expr *e) {
  while (e) {
    if (e->kind == ExprKind::ident) return e->constant ? std::string() : to_std(e->text);
    if (e->kind == ExprKind::field || e->kind == ExprKind::index ||
        e->kind == ExprKind::slice || e->kind == ExprKind::cast) {
      e = e->lhs;
      continue;
    }
    break;
  }
  return {};
}

// Path-qualified target key so distinct fields (s.a vs s.b) or distinct constant
// slots (buf[0] vs buf[1]) do not falsely conflict, while overlapping prefixes
// (buf vs buf[0], s vs s.a) do conflict.
std::string lease_target_key(const Expr *e) {
  if (!e) return {};
  if (e->kind == ExprKind::ident) return e->constant ? std::string() : to_std(e->text);
  if (e->kind == ExprKind::slice || e->kind == ExprKind::cast) return lease_target_key(e->lhs);
  if (e->kind == ExprKind::field) {
    std::string base = lease_target_key(e->lhs);
    if (base.empty()) return {};
    if (e->field_index == -2) return base;
    return base + "." + to_std(e->text);
  }
  if (e->kind == ExprKind::index) {
    std::string base = lease_target_key(e->lhs);
    if (base.empty()) return {};
    if (e->rhs && e->rhs->kind == ExprKind::int_lit && !e->rhs->negative)
      return base + "[" + std::to_string(e->rhs->int_value) + "]";
    return base;
  }
  return {};
}

bool lease_keys_conflict(const std::string &a, const std::string &b) {
  if (a.empty() || b.empty()) return false;
  if (a == b) return true;
  auto prefix = [](const std::string &shorter, const std::string &longer) {
    if (shorter.size() >= longer.size()) return false;
    if (longer.compare(0, shorter.size(), shorter) != 0) return false;
    char next = longer[shorter.size()];
    return next == '.' || next == '[';
  };
  return prefix(a, b) || prefix(b, a);
}

bool lease_const_int(const Expr *e, int64_t *out) {
  if (!e) return false;
  if (e->kind == ExprKind::int_lit) {
    *out = e->negative ? -(int64_t)e->int_value : (int64_t)e->int_value;
    return true;
  }
  if (e->kind == ExprKind::ident && e->constant && e->constant->expr)
    return lease_const_int(e->constant->expr, out);
  return false;
}

struct LeaseTargetInfo {
  const ProcDecl *release_proc = nullptr;
  std::string root_key;
  bool has_const_slot = false;
  int64_t const_slot = 0;
};

LeaseTargetInfo extract_lease_target(const Stmt *s) {
  LeaseTargetInfo info;
  if (s->expr2 && s->expr2->kind == ExprKind::call && s->expr2->proc)
    info.release_proc = s->expr2->proc;
  if (s->expr) {
    if (s->expr->kind == ExprKind::call && s->expr->args.count > 0) {
      info.root_key = lease_target_key(s->expr->args[0]);
      if (s->expr->args.count >= 2)
        info.has_const_slot = lease_const_int(s->expr->args[1], &info.const_slot);
    } else {
      info.root_key = lease_target_key(s->expr);
    }
  }
  if (info.root_key.empty() && s->expr2) {
    if (s->expr2->kind == ExprKind::call && s->expr2->args.count > 0) {
      info.root_key = lease_target_key(s->expr2->args[0]);
      if (s->expr2->args.count >= 2)
        info.has_const_slot = lease_const_int(s->expr2->args[1], &info.const_slot);
    } else {
      info.root_key = lease_target_key(s->expr2);
    }
  }
  return info;
}

bool targets_overlap(const LeaseTargetInfo &a, const LeaseTargetInfo &b) {
  if (!lease_keys_conflict(a.root_key, b.root_key)) return false;
  if (a.has_const_slot && b.has_const_slot && a.root_key == b.root_key && a.const_slot != b.const_slot)
    return false;
  return true;
}

struct LeaseChecker {
  const File *file = nullptr;
  bool ok = true;
  std::set<std::pair<int32_t, std::string>> reported;
  std::unordered_map<const ProcDecl *, std::vector<int8_t>> sink_memo;

  void fail(Loc loc, const char *code, const std::string &msg, const std::string &fix = "") {
    if (!reported.insert({loc.offset, code}).second) return;
    error_at(file->src, loc, code, msg, fix);
    ok = false;
  }

  // Returns true if procedure `p` (or anything it calls) stores a borrow-bearing
  // value into a writable view parameter `param_idx`.
  bool proc_stores_borrow_into_param(const ProcDecl *p, int32_t param_idx) {
    if (!p || param_idx < 0 || param_idx >= p->params.count) return false;
    Type pt = p->params[param_idx].type;
    if (!pt || pt->kind != TypeKind::view || pt->length != 0) return false;
    if (!lease_holds_borrow(pt->elem)) return false;
    if (p->foreign || !p->body) return true;
    auto &row = sink_memo[p];
    if ((int32_t)row.size() != p->params.count) row.assign((size_t)p->params.count, 0);
    if (row[(size_t)param_idx] == 2) return true;
    if (row[(size_t)param_idx] == 1) return false;
    if (row[(size_t)param_idx] == -1) return true;  // recursive cycle: conservative
    row[(size_t)param_idx] = -1;

    std::unordered_set<std::string> aliases;
    aliases.insert(to_std(p->params[param_idx].name));
    bool stores = false;

    std::function<void(const Expr *)> scan_e = [&](const Expr *e) {
      if (!e || stores) return;
      if (e->kind == ExprKind::call && e->proc) {
        for (int32_t i = 0; i < e->args.count && i < e->proc->params.count; i++) {
          std::string r = lease_root_ident(e->args[i]);
          if (!r.empty() && aliases.count(r) && proc_stores_borrow_into_param(e->proc, i)) {
            stores = true;
            return;
          }
        }
      }
      scan_e(e->lhs);
      scan_e(e->rhs);
      scan_e(e->third);
      for (const Expr *a : e->args) scan_e(a);
      for (const FieldInit &fi : e->fields) scan_e(fi.value);
    };

    std::function<void(const Stmt *)> scan_s = [&](const Stmt *s) {
      if (!s || stores) return;
      if (s->kind == StmtKind::var && s->expr) {
        std::string r = lease_root_ident(s->expr);
        if (!r.empty() && aliases.count(r) && lease_holds_borrow(s->type))
          aliases.insert(to_std(s->name));
      } else if (s->kind == StmtKind::assign && s->target && s->expr) {
        std::string r = lease_root_ident(s->target);
        if (!r.empty() && aliases.count(r) && lease_holds_borrow(s->expr->type)) {
          stores = true;
          return;
        }
      }
      scan_e(s->expr);
      scan_e(s->expr2);
      scan_e(s->target);
      for (const Stmt *c : s->body) scan_s(c);
      scan_s(s->then_);
      scan_s(s->else_);
      for (const SwitchCase *arm : s->cases) scan_s(arm->body);
    };

    scan_s(p->body);
    row[(size_t)param_idx] = stores ? 2 : 1;
    return stores;
  }

  struct ActiveLease {
    int depth = 0;
    std::string binding;
    bool is_write = false;
    LeaseTargetInfo target;
    Loc loc;
  };

  struct ProcState {
    LeaseChecker *self = nullptr;
    std::vector<ActiveLease> active;
    std::unordered_map<std::string, int> decl_depth;
    std::unordered_map<std::string, int> taint_depth;
    bool emit_errors = true;

    int current_depth() const { return active.empty() ? 0 : active.back().depth; }

    int var_depth(const std::string &name) const {
      auto it = decl_depth.find(name);
      return it == decl_depth.end() ? 0 : it->second;
    }

    int var_taint(const std::string &name) const {
      auto it = taint_depth.find(name);
      return it == taint_depth.end() ? 0 : it->second;
    }

    bool target_writes_through_outer_view(const Expr *e, int min_depth) const {
      while (e) {
        if (e->kind == ExprKind::index && e->lhs && e->lhs->type &&
            e->lhs->type->kind == TypeKind::view) {
          std::string root = lease_root_ident(e->lhs);
          if (root.empty() || var_depth(root) < min_depth) return true;
        }
        if (e->kind == ExprKind::field || e->kind == ExprKind::index ||
            e->kind == ExprKind::slice || e->kind == ExprKind::cast) {
          e = e->lhs;
          continue;
        }
        break;
      }
      return false;
    }

    // Returns the deepest active lease depth (> 0) that taints `e`, or 0 if untainted.
    int expr_taint(const Expr *e) {
      if (!e) return 0;
      switch (e->kind) {
        case ExprKind::int_lit:
        case ExprKind::float_lit:
        case ExprKind::bool_lit:
        case ExprKind::string_lit:
        case ExprKind::enum_value:
        case ExprKind::null_:
        case ExprKind::ct_value:
          return 0;
        case ExprKind::ident:
          if (e->constant) return 0;
          return var_taint(to_std(e->text));
        case ExprKind::slice:
          return expr_taint(e->lhs);
        case ExprKind::cast:
          return lease_holds_borrow(e->type) ? expr_taint(e->lhs) : 0;
        case ExprKind::field:
          if (e->field_index == -2) return 0;  // .count is int
          return lease_holds_borrow(e->type) ? expr_taint(e->lhs) : 0;
        case ExprKind::index:
          return lease_holds_borrow(e->type) ? expr_taint(e->lhs) : 0;
        case ExprKind::struct_lit: {
          int best = 0;
          for (const FieldInit &fi : e->fields) best = std::max(best, expr_taint(fi.value));
          return best;
        }
        case ExprKind::array_lit: {
          int best = 0;
          for (const Expr *a : e->args) best = std::max(best, expr_taint(a));
          return best;
        }
        case ExprKind::some:
        case ExprKind::sum:
        case ExprKind::try_:
        case ExprKind::unary:
          return lease_holds_borrow(e->type) ? expr_taint(e->lhs) : 0;
        case ExprKind::ifx:
          return lease_holds_borrow(e->type) ? std::max(expr_taint(e->rhs), expr_taint(e->third)) : 0;
        case ExprKind::or_else:
          return lease_holds_borrow(e->type) ? std::max(expr_taint(e->lhs), expr_taint(e->rhs)) : 0;
        case ExprKind::call: {
          if (!lease_holds_borrow(e->type)) return 0;
          int best = 0;
          for (const Expr *a : e->args) best = std::max(best, expr_taint(a));
          return best;
        }
        default:
          return 0;
      }
    }

    void check_call_against_leases(const Expr *e) {
      if (!e || e->kind != ExprKind::call || active.empty()) return;
      const ProcDecl *callee = e->proc;

      // 1. Check in-block release, requeue, conflicting submit, or mutating calls on active targets.
      if (callee && emit_errors) {
        for (const ActiveLease &L : active) {
          bool same_release = (L.target.release_proc && callee == L.target.release_proc);
          bool call_hits_target = false;
          bool target_arg_mutable = false;
          bool distinct_slot = false;
          if (e->args.count >= 2 && L.target.has_const_slot) {
            int64_t slot = 0;
            if (lease_const_int(e->args[1], &slot) && slot != L.target.const_slot) {
              std::string k0 = lease_target_key(e->args[0]);
              if (k0 == L.target.root_key) distinct_slot = true;
            }
          }
          for (int32_t i = 0; i < e->args.count; i++) {
            std::string k = lease_target_key(e->args[i]);
            if (lease_keys_conflict(k, L.target.root_key)) {
              call_hits_target = true;
              if (callee->foreign) {
                target_arg_mutable = true;
              } else if (i < callee->params.count) {
                Type pt = callee->params[i].type;
                if (pt && pt->kind == TypeKind::view && pt->length == 0)
                  target_arg_mutable = true;
              }
            }
          }
          if (same_release && !distinct_slot && (e->args.count == 0 || L.target.root_key.empty() || call_hits_target)) {
            self->fail(e->loc, "E0993",
                       "cannot call lease release procedure '" + to_std(callee->name) + "' inside an active #lease block",
                       "let the #lease block end naturally so release runs automatically once");
          } else if (call_hits_target && target_arg_mutable && !distinct_slot) {
            self->fail(e->loc, "E0993",
                       "conflicting call to '" + to_std(callee->name) + "' on active #lease target '" + L.target.root_key + "'",
                       "finish the #lease block before releasing, requeuing, mutating, or submitting work on its target");
          }
        }
      }

      // 2. Check escape-sink calls: passing a leased view alongside a writable outer
      // container whose callee stores a borrow into that container.
      if (callee) {
        int max_taint = 0;
        for (const Expr *a : e->args) max_taint = std::max(max_taint, expr_taint(a));
        if (max_taint > 0) {
          for (int32_t j = 0; j < e->args.count && j < callee->params.count; j++) {
            if (!self->proc_stores_borrow_into_param(callee, j)) continue;
            const Expr *dst = e->args[j];
            std::string root = lease_root_ident(dst);
            bool outer = root.empty() || var_depth(root) < max_taint ||
                         target_writes_through_outer_view(dst, max_taint);
            if (outer) {
              if (emit_errors) {
                self->fail(e->loc, "E0991",
                           "leased view cannot escape its #lease block through call to '" + to_std(callee->name) + "'",
                           "copy owned scalar data out of the leased view instead of retaining the view");
              }
            } else {
              taint_depth[root] = std::max(taint_depth[root], max_taint);
            }
          }
        }
      }
    }

    void check_expr(const Expr *e) {
      if (!e) return;
      check_expr(e->lhs);
      check_expr(e->rhs);
      check_expr(e->third);
      for (const Expr *a : e->args) check_expr(a);
      for (const FieldInit &fi : e->fields) check_expr(fi.value);
      if (e->kind == ExprKind::call) check_call_against_leases(e);
    }

    void check_stmt(const Stmt *s) {
      if (!s) return;
      switch (s->kind) {
        case StmtKind::block: {
          auto saved_decl = decl_depth;
          auto saved_taint = taint_depth;
          for (const Stmt *c : s->body) check_stmt(c);
          // Preserve taint added to outer-declared locals inside the block!
          for (const auto &[k, v] : taint_depth) {
            if (saved_decl.count(k)) saved_taint[k] = std::max(saved_taint[k], v);
          }
          decl_depth = std::move(saved_decl);
          taint_depth = std::move(saved_taint);
          break;
        }
        case StmtKind::var: {
          check_expr(s->expr);
          std::string name = to_std(s->name);
          decl_depth[name] = current_depth();
          int t = expr_taint(s->expr);
          if (t > 0) taint_depth[name] = t;
          break;
        }
        case StmtKind::assign: {
          check_expr(s->target);
          check_expr(s->expr);
          // 1. Direct write to an active lease target is forbidden.
          if (!active.empty() && emit_errors) {
            std::string tkey = lease_target_key(s->target);
            for (const ActiveLease &L : active) {
              if (lease_keys_conflict(tkey, L.target.root_key)) {
                self->fail(s->loc, "E0993",
                           "cannot mutate active #lease target '" + L.target.root_key + "' inside its #lease block",
                           "mutate through a write #lease view, or wait until the #lease block ends");
                break;
              }
            }
          }
          // 2. Escape check: leased view/derived value cannot be stored into outer variable/struct/slice.
          int t = expr_taint(s->expr);
          if (t > 0) {
            std::string root = lease_root_ident(s->target);
            bool escapes = root.empty() || var_depth(root) < t ||
                           target_writes_through_outer_view(s->target, t);
            if (escapes) {
              if (emit_errors) {
                self->fail(s->loc, "E0991",
                           "leased view cannot escape its #lease block via assignment to outer storage",
                           "keep leased views and records holding them inside the #lease block, or copy scalar data out");
              }
            } else {
              taint_depth[root] = std::max(taint_depth[root], t);
            }
          }
          break;
        }
        case StmtKind::ret: {
          check_expr(s->expr);
          int t = expr_taint(s->expr);
          if (t > 0 && emit_errors) {
            self->fail(s->expr ? s->expr->loc : s->loc, "E0991",
                       "leased view cannot be returned from its #lease block",
                       "copy owned data out of the leased view before returning");
          }
          break;
        }
        case StmtKind::lease_: {
          LeaseTargetInfo info = extract_lease_target(s);
          bool conflict_with_outer = false;
          bool nested_read_same_target = false;
          for (const ActiveLease &L : active) {
            if (targets_overlap(L.target, info)) {
              if (L.is_write || s->lease_write) {
                conflict_with_outer = true;
                if (emit_errors) {
                  self->fail(s->loc, "E0993",
                             std::string("conflicting nested ") + (s->lease_write ? "write" : "read") +
                             " #lease on active " + (L.is_write ? "write" : "read") +
                             "-leased target '" + L.target.root_key + "'",
                             "end the outer #lease block before opening a conflicting lease on the same target");
                }
              } else {
                nested_read_same_target = true;
              }
            }
          }
          // Validate acquire/release expressions against unrelated active leases
          // (skip self-target check when this is an admitted nested read+read lease).
          if (!nested_read_same_target && !conflict_with_outer) {
            check_expr(s->expr);
            check_expr(s->expr2);
          }
          // Check acquire expression doesn't itself borrow from a deeper inner lease?
          // Outer active leases have lower depth, so binding inherits depth = current_depth() + 1.
          int new_depth = current_depth() + 1;
          auto saved_decl = decl_depth;
          auto saved_taint = taint_depth;
          std::string bname = to_std(s->name);
          active.push_back({new_depth, bname, s->lease_write, info, s->loc});
          decl_depth[bname] = new_depth;
          taint_depth[bname] = new_depth;
          check_stmt(s->then_);
          active.pop_back();
          for (const auto &[k, v] : taint_depth) {
            if (saved_decl.count(k) && v < new_depth) saved_taint[k] = std::max(saved_taint[k], v);
          }
          decl_depth = std::move(saved_decl);
          taint_depth = std::move(saved_taint);
          break;
        }
        case StmtKind::expr:
        case StmtKind::assert_:
          check_expr(s->expr);
          break;
        case StmtKind::if_:
          check_expr(s->expr);
          check_stmt(s->then_);
          check_stmt(s->else_);
          break;
        case StmtKind::while_: {
          check_expr(s->expr);
          // 2-pass fixpoint so back-edge taint inside a loop is caught.
          bool prev = emit_errors;
          emit_errors = false;
          check_stmt(s->then_);
          emit_errors = prev;
          check_stmt(s->then_);
          break;
        }
        case StmtKind::for_range: {
          check_expr(s->expr);
          check_expr(s->expr2);
          auto saved_decl = decl_depth;
          auto saved_taint = taint_depth;
          decl_depth[to_std(s->name)] = current_depth();
          bool prev = emit_errors;
          emit_errors = false;
          check_stmt(s->then_);
          emit_errors = prev;
          check_stmt(s->then_);
          for (const auto &[k, v] : taint_depth) {
            if (saved_decl.count(k)) saved_taint[k] = std::max(saved_taint[k], v);
          }
          decl_depth = std::move(saved_decl);
          taint_depth = std::move(saved_taint);
          break;
        }
        case StmtKind::for_each: {
          check_expr(s->expr);
          auto saved_decl = decl_depth;
          auto saved_taint = taint_depth;
          std::string elem = to_std(s->name);
          decl_depth[elem] = current_depth();
          int ct = expr_taint(s->expr);
          if (ct > 0 && lease_holds_borrow(s->type)) taint_depth[elem] = ct;
          if (s->name2.count) decl_depth[to_std(s->name2)] = current_depth();
          bool prev = emit_errors;
          emit_errors = false;
          check_stmt(s->then_);
          emit_errors = prev;
          check_stmt(s->then_);
          for (const auto &[k, v] : taint_depth) {
            if (saved_decl.count(k)) saved_taint[k] = std::max(saved_taint[k], v);
          }
          decl_depth = std::move(saved_decl);
          taint_depth = std::move(saved_taint);
          break;
        }
        case StmtKind::switch_: {
          check_expr(s->expr);
          int st = expr_taint(s->expr);
          for (const SwitchCase *arm : s->cases) {
            check_expr(arm->enum_pattern);
            auto saved_decl = decl_depth;
            auto saved_taint = taint_depth;
            if (arm->binding) {
              std::string bn = to_std(arm->binding->name);
              decl_depth[bn] = current_depth();
              if (st > 0 && lease_holds_borrow(arm->binding->type)) taint_depth[bn] = st;
            }
            check_stmt(arm->body);
            for (const auto &[k, v] : taint_depth) {
              if (saved_decl.count(k)) saved_taint[k] = std::max(saved_taint[k], v);
            }
            decl_depth = std::move(saved_decl);
            taint_depth = std::move(saved_taint);
          }
          break;
        }
        case StmtKind::defer:
        case StmtKind::transaction_:
          check_stmt(s->then_);
          break;
        case StmtKind::break_:
        case StmtKind::continue_:
          break;
      }
    }
  };

  void check_proc(const ProcDecl *p) {
    if (!p || p->foreign || !p->body) return;
    ProcState st;
    st.self = this;
    for (const Param &prm : p->params) st.decl_depth[to_std(prm.name)] = 0;
    st.check_stmt(p->body);
  }
};

}  // namespace

bool lease_admit(const File *file) {
  if (!file || !file->has_leases) return true;
  LeaseChecker checker;
  checker.file = file;
  for (const ProcDecl *p : file->procs) checker.check_proc(p);
  for (const CheckDecl *c : file->checks) if (c->proc) checker.check_proc(c->proc);
  return checker.ok;
}

}  // namespace coax
