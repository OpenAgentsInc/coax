// Compile-time region, escape, and epoch checker for scoped #lease blocks (S3a)
// and view-holding aggregates across stack blocks and Arena resets/rewinds (R3, #27).
#include "coax.h"
#include <algorithm>
#include <functional>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace coax {
namespace {

bool lease_type_holds_borrow(Type t, std::set<Type> &seen) {
  if (!t) return false;
  if (t->physical) return lease_type_holds_borrow(t->physical, seen);
  if (t->kind == TypeKind::view || t->kind == TypeKind::string_) return true;
  if (!seen.insert(t).second) return false;
  if (t->kind == TypeKind::array || t->kind == TypeKind::optional) return lease_type_holds_borrow(t->elem, seen);
  if (t->kind == TypeKind::result)
    return lease_type_holds_borrow(t->elem, seen) || lease_type_holds_borrow(t->sum_error, seen);
  if (t->kind == TypeKind::struct_ && t->struct_decl) {
    for (const Field &f : t->struct_decl->fields)
      if (lease_type_holds_borrow(f.type, seen)) return true;
  }
  if (t->kind == TypeKind::union_ && t->union_decl) {
    for (const UnionVariant &v : t->union_decl->variants)
      if (v.type && v.type != &T_VOID && lease_type_holds_borrow(v.type, seen)) return true;
  }
  return false;
}

bool lease_holds_borrow(Type t) {
  std::set<Type> seen;
  return lease_type_holds_borrow(t, seen);
}

bool is_view_holding_aggregate(Type t) {
  if (!t) return false;
  if (t->physical) return is_view_holding_aggregate(t->physical);
  if (t->kind == TypeKind::view || t->kind == TypeKind::string_) return false;
  return lease_holds_borrow(t);
}

bool is_arena_struct(Type t) {
  if (!t || t->kind != TypeKind::struct_ || !t->struct_decl) return false;
  if (!str_eq(t->struct_decl->name, "Arena") || t->struct_decl->fields.count != 2) return false;
  return str_eq(t->struct_decl->fields[0].name, "buf") && str_eq(t->struct_decl->fields[1].name, "state");
}

bool is_arena_init_proc(const ProcDecl *p) {
  return p && str_eq(p->name, "arena_init") && is_arena_struct(p->ret);
}

bool is_arena_alloc_direct(const ProcDecl *p) {
  return p && (str_eq(p->name, "arena_alloc_aligned") || str_eq(p->name, "arena_alloc_bytes")) &&
         p->params.count >= 1 && is_arena_struct(p->params[0].type);
}

bool is_arena_invalidate_direct(const ProcDecl *p) {
  return p && (str_eq(p->name, "arena_rewind") || str_eq(p->name, "arena_reset")) &&
         p->params.count >= 1 && is_arena_struct(p->params[0].type);
}

std::string first_borrow_field_label(Type t, std::set<Type> &seen) {
  if (!t || !seen.insert(t).second) return {};
  if (t->kind == TypeKind::struct_ && t->struct_decl) {
    for (const Field &f : t->struct_decl->fields) {
      if (lease_holds_borrow(f.type)) {
        return to_std(t->struct_decl->name) + "." + to_std(f.name);
      }
    }
  }
  if (t->kind == TypeKind::result) return first_borrow_field_label(t->elem, seen);
  if (t->kind == TypeKind::optional || t->kind == TypeKind::array) return first_borrow_field_label(t->elem, seen);
  if (t->kind == TypeKind::union_ && t->union_decl) {
    for (const UnionVariant &v : t->union_decl->variants) {
      std::string sub = first_borrow_field_label(v.type, seen);
      if (!sub.empty()) return sub;
    }
  }
  return {};
}

std::string type_borrow_field_label(Type t) {
  std::set<Type> seen;
  return first_borrow_field_label(t, seen);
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

bool stmt_always_exits_proc(const Stmt *s) {
  if (!s) return false;
  switch (s->kind) {
    case StmtKind::ret:
      return true;
    case StmtKind::assert_:
      return s->expr && s->expr->kind == ExprKind::bool_lit && s->expr->int_value == 0;
    case StmtKind::block:
      for (int32_t i = 0; i < s->body.count; i++) {
        if (stmt_always_exits_proc(s->body[i])) return true;
      }
      return false;
    case StmtKind::if_:
      return s->then_ && s->else_ && stmt_always_exits_proc(s->then_) && stmt_always_exits_proc(s->else_);
    case StmtKind::switch_:
      if (s->cases.count == 0) return false;
      for (const SwitchCase *arm : s->cases) {
        if (!arm || !stmt_always_exits_proc(arm->body)) return false;
      }
      return true;
    default:
      return false;
  }
}

struct ArenaEpochRef {
  int arena_id = -1;
  uint64_t epoch = 0;
  int32_t alloc_line = 0;
  std::string field_label;
};

struct RegionBound {
  int lease_depth = 0;
  int stack_block_depth = 0;
  std::string field_label;
  std::string source_name;
  int32_t source_line = 0;
  bool source_is_lease = false;
  Loc assign_loc;
  Type assign_type = nullptr;
  std::vector<ArenaEpochRef> arenas;

  bool has_any() const { return lease_depth > 0 || stack_block_depth > 0 || !arenas.empty(); }

  std::string format_provenance(Type container_ty = nullptr) const {
    std::string fl = field_label;
    if (fl.empty() && container_ty) fl = type_borrow_field_label(container_ty);
    if (source_name.empty()) return {};
    const char *kind_word = source_is_lease ? "leased view '" : "local '";
    std::string line_part = source_line > 0 ? ("' declared at line " + std::to_string(source_line)) : std::string("'");
    if (!fl.empty()) {
      return " (field '" + fl + "' borrows " + kind_word + source_name + line_part + ")";
    }
    return std::string(" (borrows ") + kind_word + source_name + line_part + ")";
  }

  static RegionBound join_shortest(const RegionBound &a, const RegionBound &b) {
    RegionBound r = a;
    if (b.lease_depth > r.lease_depth) {
      r.lease_depth = b.lease_depth;
      if (b.source_is_lease) {
        r.field_label = b.field_label;
        r.source_name = b.source_name;
        r.source_line = b.source_line;
        r.source_is_lease = true;
      }
    }
    if (b.stack_block_depth > r.stack_block_depth) {
      r.stack_block_depth = b.stack_block_depth;
      if (b.assign_loc.offset) {
        r.assign_loc = b.assign_loc;
        r.assign_type = b.assign_type;
      }
      if (!r.source_is_lease) {
        r.field_label = b.field_label;
        r.source_name = b.source_name;
        r.source_line = b.source_line;
        r.source_is_lease = b.source_is_lease;
      }
    } else if (r.field_label.empty() && !b.field_label.empty() &&
               b.lease_depth == r.lease_depth && b.stack_block_depth == r.stack_block_depth) {
      r.field_label = b.field_label;
      if (!r.assign_loc.offset && b.assign_loc.offset) {
        r.assign_loc = b.assign_loc;
        r.assign_type = b.assign_type;
      }
      if (r.source_name.empty()) {
        r.source_name = b.source_name;
        r.source_line = b.source_line;
        r.source_is_lease = b.source_is_lease;
      }
    }
    for (const ArenaEpochRef &ar : b.arenas) {
      bool found = false;
      for (ArenaEpochRef &existing : r.arenas) {
        if (existing.arena_id == ar.arena_id && existing.epoch == ar.epoch) {
          if (existing.field_label.empty() && !ar.field_label.empty()) existing.field_label = ar.field_label;
          found = true;
          break;
        }
      }
      if (!found) r.arenas.push_back(ar);
    }
    return r;
  }

  RegionBound with_outer_field(const std::string &struct_field) const {
    if (!has_any() || struct_field.empty()) return *this;
    RegionBound r = *this;
    if (r.field_label.empty()) r.field_label = struct_field;
    for (ArenaEpochRef &ar : r.arenas) {
      if (ar.field_label.empty()) ar.field_label = struct_field;
    }
    return r;
  }
};

// Two-tier region value:
//   - `self`: region of top-level view descriptors directly carried by the value
//             (e.g. `buf[..]` slice pointer, or `Span.bytes` inside `Span`).
//   - `elem`: region of borrows inside elements of a slice/array (`[]Span`, `[8]PS_Token`, `[]string`),
//             projected when indexing `arr[i]` or iterating `for x: arr` so the outer array's stack
//             storage is not conflated with the lifetime of element views copied out of it.
struct RegionValue {
  RegionBound self;
  RegionBound elem;

  bool has_any() const { return self.has_any() || elem.has_any(); }

  static RegionValue join(const RegionValue &a, const RegionValue &b) {
    return {RegionBound::join_shortest(a.self, b.self), RegionBound::join_shortest(a.elem, b.elem)};
  }
};

struct ProcBorrowSummary {
  bool ready = false;
  bool in_progress = false;
  uint64_t return_from_self_mask = 0;   // bit i: param i's `self` flows into returned `self`
  uint64_t return_from_elem_mask = 0;   // bit i: param i's `elem` flows into returned `self`
  uint64_t ret_elem_from_self_mask = 0; // bit i: param i's `self` flows into returned `elem`
  uint64_t ret_elem_from_elem_mask = 0; // bit i: param i's `elem` flows into returned `elem`
  uint64_t arena_alloc_param_mask = 0;  // bit i: return value allocates a slice from Arena param i
  uint64_t arena_reset_param_mask = 0;  // bit i: calling proc resets/rewinds Arena param i
  std::vector<uint64_t> sink_from_self; // [dst_j]: bit i if param i's `self` is stored into writable slice param j
  std::vector<uint64_t> sink_from_elem; // [dst_j]: bit i if param i's `elem` is stored into writable slice param j
  std::string return_field_label;
};

struct LeaseChecker {
  const File *file = nullptr;
  bool ok = true;
  std::set<std::pair<int32_t, std::string>> reported;
  std::unordered_map<const ProcDecl *, ProcBorrowSummary> proc_summaries;

  void fail(Loc loc, const char *code, const std::string &msg, const std::string &fix = "") {
    if (!reported.insert({loc.offset, code}).second) return;
    error_at(file->src, loc, code, msg, fix);
    ok = false;
  }

  bool summaries_built = false;

  // Single monotone step of ProcBorrowSummary from current `proc_summaries` (Kleene least fixed point).
  bool step_proc_summary(const ProcDecl *p) {
    if (!p) return false;
    ProcBorrowSummary next;
    int32_t np = p->params.count;
    next.sink_from_self.assign((size_t)np, 0);
    next.sink_from_elem.assign((size_t)np, 0);
    next.return_field_label = type_borrow_field_label(p->ret);

    auto commit = [&]() -> bool {
      next.ready = true;
      ProcBorrowSummary &cur = proc_summaries[p];
      bool changed = !cur.ready ||
                     cur.return_from_self_mask != next.return_from_self_mask ||
                     cur.return_from_elem_mask != next.return_from_elem_mask ||
                     cur.ret_elem_from_self_mask != next.ret_elem_from_self_mask ||
                     cur.ret_elem_from_elem_mask != next.ret_elem_from_elem_mask ||
                     cur.arena_alloc_param_mask != next.arena_alloc_param_mask ||
                     cur.arena_reset_param_mask != next.arena_reset_param_mask ||
                     cur.sink_from_self != next.sink_from_self ||
                     cur.sink_from_elem != next.sink_from_elem;
      cur = std::move(next);
      return changed;
    };

    if (is_arena_alloc_direct(p)) {
      next.arena_alloc_param_mask = 1ULL;
      return commit();
    }
    if (is_arena_invalidate_direct(p)) {
      next.arena_reset_param_mask = 1ULL;
      return commit();
    }
    if (is_arena_init_proc(p)) {
      next.return_from_self_mask = (np >= 2) ? 3ULL : 1ULL;
      return commit();
    }
    if (p->foreign || !p->body) {
      uint64_t all_b = 0;
      for (int32_t i = 0; i < np && i < 64; i++) {
        if (lease_holds_borrow(p->params[i].type)) all_b |= (uint64_t(1) << i);
      }
      if (lease_holds_borrow(p->ret)) {
        next.return_from_self_mask = all_b;
        next.return_from_elem_mask = all_b;
      }
      return commit();
    }

    struct SymVal {
      uint64_t self_from_self = 0;
      uint64_t self_from_elem = 0;
      uint64_t elem_from_self = 0;
      uint64_t elem_from_elem = 0;
      uint64_t alloc = 0;
      uint64_t arena_id = 0;
      uint64_t writable_param_alias = 0;
    };

    std::unordered_map<std::string, SymVal> env;
    for (int32_t i = 0; i < np && i < 64; i++) {
      std::string pn = to_std(p->params[i].name);
      Type pt = p->params[i].type;
      SymVal sv;
      if (lease_holds_borrow(pt)) {
        sv.self_from_self = (uint64_t(1) << i);
        if ((pt->kind == TypeKind::view || pt->kind == TypeKind::array) && lease_holds_borrow(pt->elem)) {
          sv.elem_from_elem = (uint64_t(1) << i);
        } else {
          sv.elem_from_self = (uint64_t(1) << i);
          sv.elem_from_elem = (uint64_t(1) << i);
        }
      }
      if (is_arena_struct(pt)) sv.arena_id = (uint64_t(1) << i);
      if (pt && pt->kind == TypeKind::view && pt->length == 0 && lease_holds_borrow(pt->elem)) {
        sv.writable_param_alias = (uint64_t(1) << i);
      }
      env[pn] = sv;
    }

    auto or_sym = [](const SymVal &a, const SymVal &b) -> SymVal {
      return {a.self_from_self | b.self_from_self,
              a.self_from_elem | b.self_from_elem,
              a.elem_from_self | b.elem_from_self,
              a.elem_from_elem | b.elem_from_elem,
              a.alloc | b.alloc,
              a.arena_id | b.arena_id,
              a.writable_param_alias | b.writable_param_alias};
    };

    std::function<SymVal(const Expr *)> eval_m = [&](const Expr *e) -> SymVal {
      if (!e) return {};
      switch (e->kind) {
        case ExprKind::ident:
          if (e->constant) return {};
          return env[to_std(e->text)];
        case ExprKind::slice: {
          SymVal sub = eval_m(e->lhs);
          eval_m(e->rhs);
          eval_m(e->third);
          if (!lease_holds_borrow(e->type)) return {};
          return sub;
        }
        case ExprKind::field: {
          SymVal sub = eval_m(e->lhs);
          if (e->field_index == -2 || !lease_holds_borrow(e->type)) return {};
          SymVal out = sub;
          if (!is_arena_struct(e->type)) out.arena_id = 0;
          if (!(e->type->kind == TypeKind::view && e->type->length == 0)) out.writable_param_alias = 0;
          return out;
        }
        case ExprKind::index: {
          SymVal sub = eval_m(e->lhs);
          eval_m(e->rhs);
          if (!lease_holds_borrow(e->type)) return {};
          SymVal out;
          out.self_from_self = sub.elem_from_self;
          out.self_from_elem = sub.elem_from_elem;
          out.elem_from_self = sub.elem_from_self;
          out.elem_from_elem = sub.elem_from_elem;
          out.alloc = sub.alloc;
          return out;
        }
        case ExprKind::cast:
        case ExprKind::some:
        case ExprKind::sum:
        case ExprKind::try_:
        case ExprKind::unary: {
          SymVal sub = eval_m(e->lhs);
          if (!lease_holds_borrow(e->type)) return {};
          return sub;
        }
        case ExprKind::ifx: {
          eval_m(e->lhs);
          SymVal a = eval_m(e->rhs);
          SymVal b = eval_m(e->third);
          return lease_holds_borrow(e->type) ? or_sym(a, b) : SymVal{};
        }
        case ExprKind::or_else: {
          SymVal a = eval_m(e->lhs);
          SymVal b = eval_m(e->rhs);
          return lease_holds_borrow(e->type) ? or_sym(a, b) : SymVal{};
        }
        case ExprKind::struct_lit: {
          SymVal r;
          for (const FieldInit &fi : e->fields) {
            SymVal sub = eval_m(fi.value);
            if (fi.value && lease_holds_borrow(fi.value->type)) {
              r.self_from_self |= sub.self_from_self;
              r.self_from_elem |= sub.self_from_elem;
              r.elem_from_self |= sub.self_from_self | sub.elem_from_self;
              r.elem_from_elem |= sub.self_from_elem | sub.elem_from_elem;
              r.alloc |= sub.alloc;
            }
          }
          return r;
        }
        case ExprKind::array_lit: {
          SymVal r;
          for (const Expr *a : e->args) {
            SymVal sub = eval_m(a);
            if (a && lease_holds_borrow(a->type)) {
              r.elem_from_self |= sub.self_from_self | sub.elem_from_self;
              r.elem_from_elem |= sub.self_from_elem | sub.elem_from_elem;
              r.alloc |= sub.alloc;
            }
          }
          return r;
        }
        case ExprKind::call: {
          std::vector<SymVal> am((size_t)e->args.count);
          for (int32_t i = 0; i < e->args.count; i++) am[(size_t)i] = eval_m(e->args[i]);
          if (!e->proc) return {};
          const ProcBorrowSummary &cs = proc_summaries[e->proc];
          for (int32_t i = 0; i < e->args.count && i < 64; i++) {
            if (cs.arena_reset_param_mask & (uint64_t(1) << i)) {
              next.arena_reset_param_mask |= am[(size_t)i].arena_id;
            }
          }
          for (int32_t j = 0; j < e->args.count && j < (int32_t)cs.sink_from_self.size(); j++) {
            uint64_t dst_params = am[(size_t)j].writable_param_alias;
            if (!dst_params) continue;
            uint64_t s_self = 0, s_elem = 0;
            for (int32_t i = 0; i < e->args.count && i < 64; i++) {
              if (cs.sink_from_self[(size_t)j] & (uint64_t(1) << i)) {
                s_self |= am[(size_t)i].self_from_self;
                s_elem |= am[(size_t)i].self_from_elem;
              }
              if (cs.sink_from_elem[(size_t)j] & (uint64_t(1) << i)) {
                s_self |= am[(size_t)i].elem_from_self;
                s_elem |= am[(size_t)i].elem_from_elem;
              }
            }
            for (int32_t dp = 0; dp < np && dp < 64; dp++) {
              if (dst_params & (uint64_t(1) << dp)) {
                next.sink_from_self[(size_t)dp] |= s_self;
                next.sink_from_elem[(size_t)dp] |= s_elem;
              }
            }
          }
          if (!lease_holds_borrow(e->type)) return {};
          SymVal out;
          for (int32_t i = 0; i < e->args.count && i < 64; i++) {
            if (cs.return_from_self_mask & (uint64_t(1) << i)) {
              out.self_from_self |= am[(size_t)i].self_from_self;
              out.self_from_elem |= am[(size_t)i].self_from_elem;
            }
            if (cs.return_from_elem_mask & (uint64_t(1) << i)) {
              out.self_from_self |= am[(size_t)i].elem_from_self;
              out.self_from_elem |= am[(size_t)i].elem_from_elem;
            }
            if (cs.ret_elem_from_self_mask & (uint64_t(1) << i)) {
              out.elem_from_self |= am[(size_t)i].self_from_self;
              out.elem_from_elem |= am[(size_t)i].self_from_elem;
            }
            if (cs.ret_elem_from_elem_mask & (uint64_t(1) << i)) {
              out.elem_from_self |= am[(size_t)i].elem_from_self;
              out.elem_from_elem |= am[(size_t)i].elem_from_elem;
            }
            if (cs.arena_alloc_param_mask & (uint64_t(1) << i)) {
              out.alloc |= am[(size_t)i].arena_id;
            }
          }
          return out;
        }
        default:
          eval_m(e->lhs);
          eval_m(e->rhs);
          eval_m(e->third);
          for (const Expr *a : e->args) eval_m(a);
          for (const FieldInit &fi : e->fields) eval_m(fi.value);
          return {};
      }
    };

    auto target_indexes_view = [](const Expr *t) -> bool {
      while (t) {
        if (t->kind == ExprKind::index && t->lhs && t->lhs->type && t->lhs->type->kind == TypeKind::view) return true;
        if (t->kind == ExprKind::field || t->kind == ExprKind::index || t->kind == ExprKind::slice || t->kind == ExprKind::cast) {
          t = t->lhs;
          continue;
        }
        break;
      }
      return false;
    };

    std::function<void(const Stmt *)> walk_s = [&](const Stmt *s) {
      if (!s) return;
      switch (s->kind) {
        case StmtKind::var: {
          SymVal m = eval_m(s->expr);
          std::string nm = to_std(s->name);
          if (lease_holds_borrow(s->type) || is_arena_struct(s->type)) env[nm] = or_sym(env[nm], m);
          break;
        }
        case StmtKind::assign: {
          eval_m(s->target);
          SymVal m = eval_m(s->expr);
          std::string root = lease_root_ident(s->target);
          if (!root.empty() && s->expr && lease_holds_borrow(s->expr->type)) {
            if (target_indexes_view(s->target)) {
              uint64_t dst_p = env[root].writable_param_alias;
              for (int32_t dp = 0; dp < np && dp < 64; dp++) {
                if (dst_p & (uint64_t(1) << dp)) {
                  next.sink_from_self[(size_t)dp] |= m.self_from_self;
                  next.sink_from_elem[(size_t)dp] |= m.self_from_elem;
                }
              }
              env[root].elem_from_self |= m.self_from_self | m.elem_from_self;
              env[root].elem_from_elem |= m.self_from_elem | m.elem_from_elem;
            } else if (s->target && s->target->kind == ExprKind::index) {
              // Assigning into a local fixed array `arr[i] = val` updates `arr`'s element region!
              env[root].elem_from_self |= m.self_from_self | m.elem_from_self;
              env[root].elem_from_elem |= m.self_from_elem | m.elem_from_elem;
              env[root].alloc |= m.alloc;
            } else {
              env[root] = or_sym(env[root], m);
            }
          } else if (!root.empty() && s->expr && is_arena_struct(s->expr->type)) {
            env[root].arena_id |= m.arena_id;
          }
          break;
        }
        case StmtKind::ret: {
          SymVal m = eval_m(s->expr);
          if (lease_holds_borrow(p->ret)) {
            next.return_from_self_mask |= m.self_from_self;
            next.return_from_elem_mask |= m.self_from_elem;
            next.ret_elem_from_self_mask |= m.elem_from_self;
            next.ret_elem_from_elem_mask |= m.elem_from_elem;
            next.arena_alloc_param_mask |= m.alloc;
          }
          break;
        }
        case StmtKind::switch_: {
          SymVal sm = eval_m(s->expr);
          for (const SwitchCase *arm : s->cases) {
            eval_m(arm->enum_pattern);
            if (arm->binding && lease_holds_borrow(arm->binding->type)) {
              env[to_std(arm->binding->name)] = or_sym(env[to_std(arm->binding->name)], sm);
            }
            walk_s(arm->body);
          }
          break;
        }
        case StmtKind::for_each: {
          SymVal cm = eval_m(s->expr);
          if (lease_holds_borrow(s->type)) {
            SymVal ev;
            ev.self_from_self = cm.elem_from_self;
            ev.self_from_elem = cm.elem_from_elem;
            ev.elem_from_self = cm.elem_from_self;
            ev.elem_from_elem = cm.elem_from_elem;
            ev.alloc = cm.alloc;
            env[to_std(s->name)] = or_sym(env[to_std(s->name)], ev);
          }
          walk_s(s->then_);
          break;
        }
        default:
          eval_m(s->expr);
          eval_m(s->expr2);
          eval_m(s->target);
          for (const Stmt *c : s->body) walk_s(c);
          walk_s(s->then_);
          walk_s(s->else_);
          break;
      }
    };

    walk_s(p->body);
    walk_s(p->body);
    return commit();
  }

  void ensure_summaries() {
    if (summaries_built) return;
    summaries_built = true;
    for (const ProcDecl *p : file->procs) {
      if (!p || p->generic) continue;
      ProcBorrowSummary &cur = proc_summaries[p];
      cur.sink_from_self.assign((size_t)p->params.count, 0);
      cur.sink_from_elem.assign((size_t)p->params.count, 0);
    }
    for (int iter = 0; iter < 16; iter++) {
      bool any_changed = false;
      for (const ProcDecl *p : file->procs) {
        if (!p || p->generic) continue;
        if (step_proc_summary(p)) any_changed = true;
      }
      if (!any_changed) break;
    }
  }

  const ProcBorrowSummary &summarize_proc(const ProcDecl *p) {
    ensure_summaries();
    static const ProcBorrowSummary empty_sum{};
    auto it = proc_summaries.find(p);
    return it == proc_summaries.end() ? empty_sum : it->second;
  }

  struct ActiveLease {
    int depth = 0;
    std::string binding;
    bool is_write = false;
    LeaseTargetInfo target;
    Loc loc;
  };

  struct ArenaSlot {
    std::string name;
    uint64_t epoch = 0;
    int32_t last_invalidate_line = 0;
  };

  struct LocalMeta {
    int lease_decl_depth = 0;
    int block_decl_depth = 0;
    int32_t decl_line = 0;
    Type type = &T_INVALID;
    int arena_instance_id = -1;
  };

  struct ProcState {
    LeaseChecker *self = nullptr;
    std::vector<ActiveLease> active;
    int block_depth = 0;
    std::unordered_map<std::string, LocalMeta> locals;
    std::unordered_map<std::string, RegionValue> values;
    std::vector<ArenaSlot> arenas;
    bool emit_errors = true;

    int current_lease_depth() const { return active.empty() ? 0 : active.back().depth; }

    int var_lease_depth(const std::string &name) const {
      auto it = locals.find(name);
      return it == locals.end() ? 0 : it->second.lease_decl_depth;
    }

    int var_block_depth(const std::string &name) const {
      auto it = locals.find(name);
      return it == locals.end() ? 0 : it->second.block_decl_depth;
    }

    RegionValue var_value(const std::string &name) const {
      auto it = values.find(name);
      return it == values.end() ? RegionValue{} : it->second;
    }

    int32_t real_line(Loc loc) const {
      if (!loc.line) return 0;
      return self && self->file && self->file->src ? diagnostic_loc(self->file->src, loc).line : loc.line;
    }

    int expr_arena_instance(const Expr *e) const {
      if (!e) return -1;
      if (e->kind == ExprKind::ident && !e->constant) {
        auto it = locals.find(to_std(e->text));
        return it == locals.end() ? -1 : it->second.arena_instance_id;
      }
      if (e->kind == ExprKind::cast || e->kind == ExprKind::try_) return expr_arena_instance(e->lhs);
      return -1;
    }

    void check_var_not_stale_arena(const std::string &name, Type use_ty, Loc use_loc) {
      if (!emit_errors) return;
      auto it = values.find(name);
      if (it == values.end()) return;
      RegionBound combined = RegionBound::join_shortest(it->second.self, it->second.elem);
      for (const ArenaEpochRef &ar : combined.arenas) {
        if (ar.arena_id >= 0 && (size_t)ar.arena_id < arenas.size()) {
          const ArenaSlot &slot = arenas[(size_t)ar.arena_id];
          if (slot.epoch != ar.epoch) {
            std::string fl = ar.field_label;
            if (fl.empty() && use_ty) fl = type_borrow_field_label(use_ty);
            std::string prov;
            if (!fl.empty()) {
              prov = " (field '" + fl + "' borrows from arena '" + slot.name + "' allocated at line " +
                     std::to_string(ar.alloc_line) + ")";
            } else {
              prov = " (borrows from arena '" + slot.name + "' allocated at line " +
                     std::to_string(ar.alloc_line) + ")";
            }
            self->fail(use_loc, "E0928",
                       "borrowed view or aggregate '" + name + "' cannot be used after arena '" + slot.name +
                           "' was reset or rewound at line " + std::to_string(slot.last_invalidate_line) + prov,
                       "re-allocate from the arena after rewinding/resetting, or copy scalar data out beforehand");
            return;
          }
        }
      }
    }

    bool target_writes_through_outer_view_lease(const Expr *e, int min_lease_depth) const {
      while (e) {
        if (e->kind == ExprKind::index && e->lhs && e->lhs->type &&
            e->lhs->type->kind == TypeKind::view) {
          std::string root = lease_root_ident(e->lhs);
          if (root.empty() || var_lease_depth(root) < min_lease_depth) return true;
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

    bool target_writes_through_outer_view_block(const Expr *e, int min_block_depth) const {
      while (e) {
        if (e->kind == ExprKind::index && e->lhs && e->lhs->type &&
            e->lhs->type->kind == TypeKind::view) {
          std::string root = lease_root_ident(e->lhs);
          if (root.empty() || var_block_depth(root) < min_block_depth) return true;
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

    RegionValue expr_region(const Expr *e) {
      if (!e) return {};
      switch (e->kind) {
        case ExprKind::int_lit:
        case ExprKind::float_lit:
        case ExprKind::bool_lit:
        case ExprKind::string_lit:
        case ExprKind::enum_value:
        case ExprKind::null_:
        case ExprKind::ct_value:
          return {};
        case ExprKind::ident:
          if (e->constant) return {};
          return var_value(to_std(e->text));
        case ExprKind::slice: {
          if (!lease_holds_borrow(e->type)) return {};
          RegionValue sub = expr_region(e->lhs);
          // Slicing a local fixed array `[N]T` directly borrows `arr`'s stack storage for the outer `[]T` descriptor (`self`),
          // while `elem` preserves whatever borrows were stored inside `arr`'s elements!
          if (e->lhs && e->lhs->type && e->lhs->type->kind == TypeKind::array) {
            std::string root = lease_root_ident(e->lhs);
            auto it = locals.find(root);
            if (it != locals.end() && it->second.block_decl_depth > 0) {
              RegionBound local_arr;
              local_arr.stack_block_depth = it->second.block_decl_depth;
              local_arr.source_name = root;
              local_arr.source_line = it->second.decl_line;
              local_arr.source_is_lease = false;
              sub.self = RegionBound::join_shortest(sub.self, local_arr);
            }
          }
          // Slicing `arena.buf[..]` ties `self` to `arena`'s current epoch!
          if (e->lhs && e->lhs->kind == ExprKind::field && str_eq(e->lhs->text, "buf") &&
              e->lhs->lhs && is_arena_struct(e->lhs->lhs->type)) {
            int aid = expr_arena_instance(e->lhs->lhs);
            if (aid >= 0 && (size_t)aid < arenas.size()) {
              RegionBound ar_b;
              ar_b.arenas.push_back({aid, arenas[(size_t)aid].epoch, real_line(e->loc), {}});
              sub.self = RegionBound::join_shortest(sub.self, ar_b);
            }
          }
          return sub;
        }
        case ExprKind::cast:
          return lease_holds_borrow(e->type) ? expr_region(e->lhs) : RegionValue{};
        case ExprKind::field:
          if (e->field_index == -2 || !lease_holds_borrow(e->type)) return {};
          return expr_region(e->lhs);
        case ExprKind::index: {
          if (!lease_holds_borrow(e->type)) return {};
          RegionValue sub = expr_region(e->lhs);
          return {sub.elem, sub.elem};
        }
        case ExprKind::struct_lit: {
          RegionValue best;
          std::string sname = (e->type && e->type->kind == TypeKind::struct_ && e->type->struct_decl)
                                  ? to_std(e->type->struct_decl->name)
                                  : std::string();
          for (const FieldInit &fi : e->fields) {
            if (!fi.value || !lease_holds_borrow(fi.value->type)) continue;
            RegionValue sub = expr_region(fi.value);
            RegionBound sf = sub.self;
            RegionBound ef = RegionBound::join_shortest(sub.self, sub.elem);
            if (!sname.empty() && fi.name.count > 0) {
              std::string fl = sname + "." + to_std(fi.name);
              sf = sf.with_outer_field(fl);
              ef = ef.with_outer_field(fl);
            }
            best.self = RegionBound::join_shortest(best.self, sf);
            best.elem = RegionBound::join_shortest(best.elem, ef);
          }
          return best;
        }
        case ExprKind::array_lit: {
          RegionValue best;
          for (const Expr *a : e->args) {
            if (a && lease_holds_borrow(a->type)) {
              RegionValue sub = expr_region(a);
              RegionBound item = RegionBound::join_shortest(sub.self, sub.elem);
              best.elem = RegionBound::join_shortest(best.elem, item);
            }
          }
          return best;
        }
        case ExprKind::some:
        case ExprKind::sum:
        case ExprKind::try_:
        case ExprKind::unary:
          return lease_holds_borrow(e->type) ? expr_region(e->lhs) : RegionValue{};
        case ExprKind::ifx:
          return lease_holds_borrow(e->type) ? RegionValue::join(expr_region(e->rhs), expr_region(e->third)) : RegionValue{};
        case ExprKind::or_else:
          return lease_holds_borrow(e->type) ? RegionValue::join(expr_region(e->lhs), expr_region(e->rhs)) : RegionValue{};
        case ExprKind::call: {
          if (!lease_holds_borrow(e->type)) return {};
          if (!e->proc) {
            RegionValue best;
            for (const Expr *a : e->args) best = RegionValue::join(best, expr_region(a));
            return best;
          }
          const ProcBorrowSummary &sum = self->summarize_proc(e->proc);
          RegionValue best;
          for (int32_t i = 0; i < e->args.count && i < 64; i++) {
            RegionValue av = expr_region(e->args[i]);
            if (sum.return_from_self_mask & (uint64_t(1) << i)) {
              RegionBound s = av.self;
              if (!sum.return_field_label.empty()) s = s.with_outer_field(sum.return_field_label);
              best.self = RegionBound::join_shortest(best.self, s);
            }
            if (sum.return_from_elem_mask & (uint64_t(1) << i)) {
              RegionBound s = av.elem;
              if (!sum.return_field_label.empty()) s = s.with_outer_field(sum.return_field_label);
              best.self = RegionBound::join_shortest(best.self, s);
            }
            if (sum.ret_elem_from_self_mask & (uint64_t(1) << i)) {
              best.elem = RegionBound::join_shortest(best.elem, av.self);
            }
            if (sum.ret_elem_from_elem_mask & (uint64_t(1) << i)) {
              best.elem = RegionBound::join_shortest(best.elem, av.elem);
            }
            if (sum.arena_alloc_param_mask & (uint64_t(1) << i)) {
              int aid = expr_arena_instance(e->args[i]);
              if (aid >= 0 && (size_t)aid < arenas.size()) {
                RegionBound ar_b;
                ar_b.arenas.push_back({aid, arenas[(size_t)aid].epoch, real_line(e->loc), sum.return_field_label});
                best.self = RegionBound::join_shortest(best.self, ar_b);
              }
            }
          }
          return best;
        }
        default:
          return {};
      }
    }

    RegionBound effective_aggregate_bound(const Expr *e, const RegionValue &rv) const {
      if (e && e->type && e->type->kind == TypeKind::array) {
        return RegionBound::join_shortest(rv.self, rv.elem);
      }
      return rv.self;
    }

    void check_call_effects_and_escapes(const Expr *e) {
      if (!e || e->kind != ExprKind::call) return;
      const ProcDecl *callee = e->proc;

      // 1. Active #lease conflict / premature release check (E0993).
      if (!active.empty() && callee && emit_errors) {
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

      if (!callee) return;
      const ProcBorrowSummary &cs = self->summarize_proc(callee);

      // 2. Per-parameter escape-sink checks: check ONLY source arguments that actually flow into sink parameter `j`!
      std::vector<RegionValue> arg_rv((size_t)e->args.count);
      for (int32_t i = 0; i < e->args.count; i++) arg_rv[(size_t)i] = expr_region(e->args[i]);

      for (int32_t j = 0; j < e->args.count && j < (int32_t)cs.sink_from_self.size(); j++) {
        uint64_t m_self = cs.sink_from_self[(size_t)j];
        uint64_t m_elem = cs.sink_from_elem[(size_t)j];
        if (!m_self && !m_elem) continue;
        RegionBound stored;
        bool any_agg_src = false;
        for (int32_t i = 0; i < e->args.count && i < 64; i++) {
          if (m_self & (uint64_t(1) << i)) {
            if (arg_rv[(size_t)i].self.has_any() && e->args[i] && is_view_holding_aggregate(e->args[i]->type))
              any_agg_src = true;
            stored = RegionBound::join_shortest(stored, arg_rv[(size_t)i].self);
          }
          if (m_elem & (uint64_t(1) << i)) {
            if (arg_rv[(size_t)i].elem.has_any() && e->args[i] && is_view_holding_aggregate(e->args[i]->type))
              any_agg_src = true;
            stored = RegionBound::join_shortest(stored, arg_rv[(size_t)i].elem);
          }
        }
        if (!stored.has_any()) continue;
        const Expr *dst = e->args[j];
        std::string root = lease_root_ident(dst);
        if (stored.lease_depth > 0) {
          bool outer = root.empty() || var_lease_depth(root) < stored.lease_depth ||
                       target_writes_through_outer_view_lease(dst, stored.lease_depth);
          if (outer) {
            if (emit_errors) {
              const char *code = any_agg_src ? "E0928" : "E0991";
              self->fail(e->loc, code,
                         "leased view cannot escape its #lease block through call to '" + to_std(callee->name) +
                             "'" + stored.format_provenance(),
                         "copy owned scalar data out of the leased view instead of retaining the view");
            }
            continue;
          }
        }
        if (stored.stack_block_depth > 1) {
          bool caller_escape = root.empty() || var_block_depth(root) == 0 ||
                               target_writes_through_outer_view_block(dst, 1);
          if (caller_escape) {
            if (emit_errors) {
              self->fail(e->loc, "E0928",
                         "view-holding value escapes its inner stack block region through call to '" +
                             to_std(callee->name) + "'" + stored.format_provenance(),
                         "declare the backing array in the outer scope or copy owned data instead of storing the view");
            }
            continue;
          }
          stored.assign_loc = e->loc;
        }
        if (!root.empty()) {
          values[root].elem = RegionBound::join_shortest(values[root].elem, stored);
        }
      }

      // 3. Arena epoch advancement: `arena_rewind(arena, ...)` / `arena_reset(arena)` (direct or transitive).
      for (int32_t i = 0; i < e->args.count && i < 64; i++) {
        if (cs.arena_reset_param_mask & (uint64_t(1) << i)) {
          int aid = expr_arena_instance(e->args[i]);
          if (aid >= 0 && (size_t)aid < arenas.size()) {
            arenas[(size_t)aid].epoch++;
            arenas[(size_t)aid].last_invalidate_line = real_line(e->loc);
          }
        }
      }
    }

    void check_expr(const Expr *e) {
      if (!e) return;
      if (e->kind == ExprKind::ident && !e->constant) {
        check_var_not_stale_arena(to_std(e->text), e->type, e->loc);
        return;
      }
      check_expr(e->lhs);
      check_expr(e->rhs);
      check_expr(e->third);
      for (const Expr *a : e->args) check_expr(a);
      for (const FieldInit &fi : e->fields) check_expr(fi.value);
      if (e->kind == ExprKind::call) check_call_effects_and_escapes(e);
    }

    void merge_arena_epochs_from(const std::vector<ArenaSlot> &other) {
      for (size_t i = 0; i < arenas.size() && i < other.size(); i++) {
        if (other[i].epoch > arenas[i].epoch) {
          arenas[i].epoch = other[i].epoch;
          arenas[i].last_invalidate_line = other[i].last_invalidate_line;
        }
      }
    }

    void check_stmt(const Stmt *s) {
      if (!s) return;
      switch (s->kind) {
        case StmtKind::block: {
          block_depth++;
          auto saved_locals = locals;
          auto saved_values = values;
          for (const Stmt *c : s->body) check_stmt(c);
          bool exits_proc = stmt_always_exits_proc(s);
          if (!exits_proc && block_depth >= 2) {
            for (const auto &[k, rv] : values) {
              auto lit = saved_locals.find(k);
              if (lit == saved_locals.end()) continue;
              RegionBound combined = RegionBound::join_shortest(rv.self, rv.elem);
              if (combined.stack_block_depth >= block_depth && lit->second.block_decl_depth < block_depth) {
                if (emit_errors) {
                  Loc wloc = combined.assign_loc.offset ? combined.assign_loc : s->loc;
                  self->fail(wloc, "E0928",
                             "view-holding value escapes its inner stack block region via assignment to outer storage" +
                                 combined.format_provenance(combined.assign_type ? combined.assign_type : lit->second.type),
                             "declare the backing array in the outer scope or copy owned data instead of storing the view");
                }
              } else {
                saved_values[k] = RegionValue::join(saved_values[k], rv);
              }
            }
          }
          locals = std::move(saved_locals);
          values = std::move(saved_values);
          block_depth--;
          break;
        }
        case StmtKind::var: {
          check_expr(s->expr);
          std::string name = to_std(s->name);
          LocalMeta meta;
          meta.lease_decl_depth = current_lease_depth();
          meta.block_decl_depth = block_depth;
          meta.decl_line = real_line(s->loc);
          meta.type = s->type;
          if (is_arena_struct(s->type)) {
            int aid = expr_arena_instance(s->expr);
            if (aid < 0 && s->expr && s->expr->kind == ExprKind::call && is_arena_init_proc(s->expr->proc)) {
              aid = (int)arenas.size();
              arenas.push_back({name, 0, 0});
            }
            meta.arena_instance_id = aid;
          }
          locals[name] = meta;
          RegionValue rv = expr_region(s->expr);
          if (rv.has_any()) values[name] = rv;
          else values.erase(name);
          break;
        }
        case StmtKind::assign: {
          bool whole_ident_reassign = (s->target && s->target->kind == ExprKind::ident && !s->target->constant &&
                                       s->op == Tok::equal);
          if (!whole_ident_reassign) check_expr(s->target);
          check_expr(s->expr);

          // 1. Direct write to an active lease target is forbidden (E0993).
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

          // 2. Escape checks: #lease region (E0991 / E0928) and inner lexical stack-block region (E0928).
          RegionValue rv = expr_region(s->expr);
          RegionBound rb = effective_aggregate_bound(s->expr, rv);
          std::string root = lease_root_ident(s->target);
          if (whole_ident_reassign && !root.empty() && is_arena_struct(s->target->type)) {
            int aid = expr_arena_instance(s->expr);
            if (aid >= 0 && locals.count(root)) locals[root].arena_instance_id = aid;
          }
          if (rb.lease_depth > 0) {
            bool escapes = root.empty() || var_lease_depth(root) < rb.lease_depth ||
                           target_writes_through_outer_view_lease(s->target, rb.lease_depth);
            if (escapes) {
              if (emit_errors) {
                const char *code = (s->expr && is_view_holding_aggregate(s->expr->type)) ? "E0928" : "E0991";
                self->fail(s->loc, code,
                           "leased view cannot escape its #lease block via assignment to outer storage" +
                               rb.format_provenance(s->expr ? s->expr->type : nullptr),
                           "keep leased views and records holding them inside the #lease block, or copy scalar data out");
              }
              break;
            }
          }
          if (rb.stack_block_depth > 1) {
            bool caller_escape = root.empty() || var_block_depth(root) == 0 ||
                                 target_writes_through_outer_view_block(s->target, 1);
            if (caller_escape) {
              if (emit_errors) {
                self->fail(s->loc, "E0928",
                           "view-holding value escapes its inner stack block region via assignment to outer storage" +
                               rb.format_provenance(s->expr ? s->expr->type : nullptr),
                           "declare the backing array in the outer scope or copy owned data instead of storing the view");
              }
              break;
            }
            Loc wloc = s->expr ? s->expr->loc : s->loc;
            rv.self.assign_loc = wloc;
            rv.self.assign_type = s->expr ? s->expr->type : nullptr;
            rv.elem.assign_loc = wloc;
            rv.elem.assign_type = s->expr ? s->expr->type : nullptr;
          }
          if (!root.empty()) {
            if (whole_ident_reassign) {
              if (rv.has_any()) values[root] = rv;
              else values.erase(root);
            } else if (s->target && s->target->kind == ExprKind::index) {
              if (rv.has_any()) {
                RegionBound item = RegionBound::join_shortest(rv.self, rv.elem);
                values[root].elem = RegionBound::join_shortest(values[root].elem, item);
              }
            } else if (rv.has_any()) {
              values[root] = RegionValue::join(values[root], rv);
            }
          }
          break;
        }
        case StmtKind::ret: {
          check_expr(s->expr);
          RegionValue rv = expr_region(s->expr);
          RegionBound rb = effective_aggregate_bound(s->expr, rv);
          if (rb.lease_depth > 0 && emit_errors) {
            self->fail(s->expr ? s->expr->loc : s->loc, "E0991",
                       "leased view cannot be returned from its #lease block" +
                           rb.format_provenance(s->expr ? s->expr->type : nullptr),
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
          if (!nested_read_same_target && !conflict_with_outer) {
            check_expr(s->expr);
            check_expr(s->expr2);
          }
          int new_lease_depth = current_lease_depth() + 1;
          auto saved_locals = locals;
          auto saved_values = values;
          std::string bname = to_std(s->name);
          active.push_back({new_lease_depth, bname, s->lease_write, info, s->loc});
          LocalMeta lm;
          lm.lease_decl_depth = new_lease_depth;
          lm.block_decl_depth = block_depth + 1;
          lm.decl_line = real_line(s->loc);
          lm.type = s->type;
          locals[bname] = lm;
          RegionBound lr;
          lr.lease_depth = new_lease_depth;
          lr.source_name = bname;
          lr.source_line = real_line(s->loc);
          lr.source_is_lease = true;
          values[bname] = {lr, lr};
          check_stmt(s->then_);
          active.pop_back();
          for (const auto &[k, rv] : values) {
            if (saved_locals.count(k)) {
              if (rv.self.lease_depth < new_lease_depth)
                saved_values[k].self = RegionBound::join_shortest(saved_values[k].self, rv.self);
              if (rv.elem.lease_depth < new_lease_depth)
                saved_values[k].elem = RegionBound::join_shortest(saved_values[k].elem, rv.elem);
            }
          }
          locals = std::move(saved_locals);
          values = std::move(saved_values);
          break;
        }
        case StmtKind::expr:
        case StmtKind::assert_:
          check_expr(s->expr);
          break;
        case StmtKind::if_: {
          check_expr(s->expr);
          auto base_arenas = arenas;
          auto base_values = values;
          check_stmt(s->then_);
          auto then_arenas = arenas;
          auto then_values = values;
          arenas = base_arenas;
          values = base_values;
          check_stmt(s->else_);
          merge_arena_epochs_from(then_arenas);
          for (const auto &[k, rv] : then_values) {
            if (locals.count(k)) values[k] = RegionValue::join(values[k], rv);
          }
          break;
        }
        case StmtKind::while_: {
          check_expr(s->expr);
          for (const Expr *d : s->decreases) check_expr(d);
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
          auto saved_locals = locals;
          auto saved_values = values;
          LocalMeta cm;
          cm.lease_decl_depth = current_lease_depth();
          cm.block_decl_depth = block_depth + 1;
          cm.decl_line = s->loc.line;
          cm.type = s->type;
          locals[to_std(s->name)] = cm;
          bool prev = emit_errors;
          emit_errors = false;
          check_stmt(s->then_);
          emit_errors = prev;
          check_stmt(s->then_);
          for (const auto &[k, rv] : values) {
            if (saved_locals.count(k)) saved_values[k] = RegionValue::join(saved_values[k], rv);
          }
          locals = std::move(saved_locals);
          values = std::move(saved_values);
          break;
        }
        case StmtKind::parallel_for: {
          check_expr(s->expr);
          check_expr(s->expr2);
          check_expr(s->target);
          auto saved_locals = locals;
          auto saved_values = values;
          RegionValue tr = expr_region(s->target);
          for (int32_t i = 0; i < s->body.count; i++) {
            const Stmt *vs = s->body[i];
            if (!vs) continue;
            LocalMeta cm;
            cm.lease_decl_depth = current_lease_depth();
            cm.block_decl_depth = block_depth + 1;
            cm.decl_line = vs->loc.line;
            cm.type = vs->type;
            std::string nm = to_std(vs->name);
            locals[nm] = cm;
            if (i == 1 && tr.has_any()) values[nm] = tr;
          }
          bool prev = emit_errors;
          emit_errors = false;
          check_stmt(s->then_);
          emit_errors = prev;
          check_stmt(s->then_);
          locals = std::move(saved_locals);
          values = std::move(saved_values);
          break;
        }
        case StmtKind::for_each: {
          check_expr(s->expr);
          RegionValue cr = expr_region(s->expr);
          auto saved_locals = locals;
          auto saved_values = values;
          std::string elem = to_std(s->name);
          LocalMeta em;
          em.lease_decl_depth = current_lease_depth();
          em.block_decl_depth = block_depth + 1;
          em.decl_line = s->loc.line;
          em.type = s->type;
          locals[elem] = em;
          if (cr.elem.has_any() && lease_holds_borrow(s->type)) values[elem] = {cr.elem, cr.elem};
          if (s->name2.count) {
            LocalMeta im = em;
            im.type = &T_S64;
            locals[to_std(s->name2)] = im;
          }
          bool prev = emit_errors;
          emit_errors = false;
          check_stmt(s->then_);
          emit_errors = prev;
          check_stmt(s->then_);
          for (const auto &[k, rv] : values) {
            if (saved_locals.count(k)) saved_values[k] = RegionValue::join(saved_values[k], rv);
          }
          locals = std::move(saved_locals);
          values = std::move(saved_values);
          break;
        }
        case StmtKind::switch_: {
          check_expr(s->expr);
          RegionValue sr = expr_region(s->expr);
          auto base_arenas = arenas;
          auto merged_arenas = arenas;
          auto base_values = values;
          auto merged_values = values;
          for (const SwitchCase *arm : s->cases) {
            arenas = base_arenas;
            values = base_values;
            check_expr(arm->enum_pattern);
            auto saved_locals = locals;
            if (arm->binding) {
              std::string bn = to_std(arm->binding->name);
              LocalMeta bm;
              bm.lease_decl_depth = current_lease_depth();
              bm.block_decl_depth = block_depth + 1;
              bm.decl_line = arm->binding->loc.line;
              bm.type = arm->binding->type;
              locals[bn] = bm;
              if (sr.has_any() && lease_holds_borrow(arm->binding->type)) values[bn] = sr;
            }
            check_stmt(arm->body);
            for (size_t i = 0; i < merged_arenas.size() && i < arenas.size(); i++) {
              if (arenas[i].epoch > merged_arenas[i].epoch) merged_arenas[i] = arenas[i];
            }
            for (const auto &[k, rv] : values) {
              if (saved_locals.count(k)) merged_values[k] = RegionValue::join(merged_values[k], rv);
            }
            locals = std::move(saved_locals);
          }
          arenas = std::move(merged_arenas);
          values = std::move(merged_values);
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
    if (!p || p->foreign || p->generic || !p->body) return;
    ProcState st;
    st.self = this;
    for (const Param &prm : p->params) {
      LocalMeta pm;
      pm.lease_decl_depth = 0;
      pm.block_decl_depth = 0;
      pm.decl_line = prm.loc.line;
      pm.type = prm.type;
      if (is_arena_struct(prm.type)) {
        int aid = (int)st.arenas.size();
        st.arenas.push_back({to_std(prm.name), 0, 0});
        pm.arena_instance_id = aid;
      }
      st.locals[to_std(prm.name)] = pm;
    }
    st.check_stmt(p->body);
  }
};

}  // namespace

bool lease_admit(const File *file) {
  if (!file) return true;
  LeaseChecker checker;
  checker.file = file;
  std::unordered_set<const ProcDecl *> failed_origins;
  for (const ProcDecl *p : file->procs) {
    if (p->origin && failed_origins.count(p->origin)) continue;
    size_t prev_rep = checker.reported.size();
    checker.check_proc(p);
    if (checker.reported.size() != prev_rep && p->origin) failed_origins.insert(p->origin);
  }
  for (const CheckDecl *c : file->checks) {
    if (c && c->proc) checker.check_proc(c->proc);
  }
  return checker.ok;
}

}  // namespace coax
