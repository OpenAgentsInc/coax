// Compile-time ownership and linearity checker for @linear move-only resource types (#27).
#include "coax.h"
#include <algorithm>
#include <functional>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace coax {

namespace {

bool type_is_linear_rec(Type t, std::set<Type> &seen) {
  if (!t) return false;
  if (t->physical) return type_is_linear_rec(t->physical, seen);
  if (!seen.insert(t).second) return false;
  switch (t->kind) {
    case TypeKind::array:
      return t->length > 0 && type_is_linear_rec(t->elem, seen);
    case TypeKind::optional:
      return type_is_linear_rec(t->elem, seen);
    case TypeKind::result:
      return type_is_linear_rec(t->elem, seen) || type_is_linear_rec(t->sum_error, seen);
    case TypeKind::struct_:
      if (!t->struct_decl) return false;
      if (t->struct_decl->linear) return true;
      for (const Field &f : t->struct_decl->fields)
        if (type_is_linear_rec(f.type, seen)) return true;
      return false;
    case TypeKind::union_:
      if (!t->union_decl) return false;
      for (const UnionVariant &v : t->union_decl->variants)
        if (v.type && v.type != &T_VOID && type_is_linear_rec(v.type, seen)) return true;
      return false;
    default:
      return false;
  }
}

uint64_t struct_linear_field_mask(Type t) {
  if (!t || t->kind != TypeKind::struct_ || !t->struct_decl) return 0;
  uint64_t mask = 0;
  for (int32_t i = 0; i < t->struct_decl->fields.count && i < 64; i++) {
    if (type_is_linear(t->struct_decl->fields[i].type)) mask |= (uint64_t(1) << i);
  }
  return mask;
}

bool type_has_view_of_linear(Type t, std::set<Type> &seen) {
  if (!t) return false;
  if (t->physical) return type_has_view_of_linear(t->physical, seen);
  if (t->kind == TypeKind::view) return type_is_linear(t->elem);
  if (!seen.insert(t).second) return false;
  if (t->kind == TypeKind::array || t->kind == TypeKind::optional)
    return type_has_view_of_linear(t->elem, seen);
  if (t->kind == TypeKind::result)
    return type_has_view_of_linear(t->elem, seen) || type_has_view_of_linear(t->sum_error, seen);
  if (t->kind == TypeKind::struct_ && t->struct_decl) {
    for (const Field &f : t->struct_decl->fields)
      if (type_has_view_of_linear(f.type, seen)) return true;
  }
  if (t->kind == TypeKind::union_ && t->union_decl) {
    for (const UnionVariant &v : t->union_decl->variants)
      if (v.type && v.type != &T_VOID && type_has_view_of_linear(v.type, seen)) return true;
  }
  return false;
}

bool type_contains_linear_view(Type t) {
  std::set<Type> seen;
  return type_has_view_of_linear(t, seen);
}

bool expr_is_const_false(const Expr *e) {
  if (!e) return false;
  if (e->kind == ExprKind::bool_lit) return e->int_value == 0;
  if (e->kind == ExprKind::unary && e->op == Tok::bang && !e->trunc && e->lhs && e->lhs->kind == ExprKind::bool_lit)
    return e->lhs->int_value != 0;
  return false;
}

enum class LState : uint8_t { Live, Moved, DeferredConsume };

struct BindingMeta {
  int id = 0;
  std::string name;
  Type type = &T_INVALID;
  Loc decl_loc;
  int scope_depth = 0;
  bool is_linear = false;
  bool is_ref_param = false;
  bool is_consume_param = false;
  uint64_t all_linear_fields = 0;
};

struct BindingStatus {
  LState state = LState::Live;
  Loc witness_loc;
  int defer_scope_depth = -1;
  uint64_t moved_fields = 0;
};

struct FlowState {
  bool unreachable = false;
  std::vector<BindingStatus> slots;
};

struct LinearChecker {
  const File *file = nullptr;
  bool ok = true;
  bool suppress_unconsumed = false;
  std::set<std::pair<int32_t, std::string>> reported;

  void fail(Loc loc, const char *code, const std::string &msg, const std::string &fix = "") {
    if (suppress_unconsumed && std::strcmp(code, "E0926") == 0) return;
    if (!reported.insert({loc.offset, code}).second) return;
    error_at(file->src, loc, code, msg, fix);
    ok = false;
  }

  void check_declarations() {
    auto check_struct = [&](const StructDecl *d) {
      if (!d) return;
      if (d->linear) {
        Loc at = d->linear_loc.line ? d->linear_loc : d->loc;
        if (d->persisted) {
          fail(at, "E0927",
               "@linear struct '" + to_std(d->name) + "' cannot be marked #persisted",
               "persisted records are value-serialized; keep @linear for transient runtime tickets and handles");
        }
        if (d->identity != 0) {
          fail(at, "E0927",
               "@linear struct '" + to_std(d->name) + "' cannot be marked @id",
               "@id types are copyable and equatable; use @linear on move-only resource tickets instead");
        }
      }
      if (!d->generic) {
        for (const Field &f : d->fields) {
          if (type_contains_linear_view(f.type)) {
            fail(f.loc, "E0927",
                 "field '" + to_std(f.name) + "' cannot hold a slice view over move-only @linear elements",
                 "store copyable state in slices and pass @linear tickets explicitly by value, 'consume', or 'ref'");
          }
          if (f.init && type_is_linear(f.type)) {
            fail(f.loc, "E0927",
                 "field '" + to_std(f.name) + "' of move-only @linear type '" + std::string(type_name(f.type)) +
                     "' cannot have a default initializer",
                 "construct @linear fields explicitly at each struct literal site");
          }
        }
      }
    };
    for (const StructDecl *d : file->generic_structs) check_struct(d);
    for (const StructDecl *d : file->structs) check_struct(d);
    for (const UnionDecl *u : file->unions) {
      if (!u) continue;
      for (const UnionVariant &v : u->variants) {
        if (type_contains_linear_view(v.type)) {
          fail(v.loc, "E0927",
               "variant '" + to_std(v.name) + "' cannot hold a slice view over move-only @linear elements");
        }
      }
    }
    for (const ConstDecl *c : file->constants) {
      if (!c) continue;
      if (type_is_linear(c->type) || type_contains_linear_view(c->type)) {
        fail(c->loc, "E0927",
             "global constant '" + to_std(c->name) + "' cannot have move-only @linear type '" +
                 std::string(type_name(c->type)) + "'",
             "reading a global constant implicitly copies its value; pass @linear tickets explicitly");
      }
    }
  }

  struct ProcAnalyzer {
    LinearChecker *self = nullptr;
    const ProcDecl *proc = nullptr;
    std::vector<BindingMeta> bindings;
    std::unordered_map<std::string, std::vector<int>> env;
    int current_scope = 0;
    int loop_scope = -1;
    int continue_target_scope = -1;
    int transaction_scope = -1;
    int pending_call_moves = 0;
    bool in_defer = false;
    int defer_enclosing_scope = -1;
    bool emit_errors = true;

    void report(Loc loc, const char *code, const std::string &msg, const std::string &fix = "") {
      if (emit_errors) self->fail(loc, code, msg, fix);
    }

    int lookup(const std::string &name) const {
      auto it = env.find(name);
      if (it == env.end() || it->second.empty()) return -1;
      return it->second.back();
    }

    int declare(const std::string &name, Type ty, Loc loc, FlowState &st, bool is_ref = false,
                bool is_consume = false) {
      int id = (int)bindings.size();
      BindingMeta m;
      m.id = id;
      m.name = name;
      m.type = ty;
      m.decl_loc = loc;
      m.scope_depth = current_scope;
      m.is_linear = type_is_linear(ty);
      m.is_ref_param = is_ref;
      m.is_consume_param = is_consume;
      m.all_linear_fields = struct_linear_field_mask(ty);
      bindings.push_back(m);
      env[name].push_back(id);
      if ((int)st.slots.size() <= id) st.slots.resize((size_t)id + 1);
      st.slots[(size_t)id] = BindingStatus{LState::Live, loc, -1, 0};
      return id;
    }

    void undeclare(const std::string &name, int id) {
      auto it = env.find(name);
      if (it != env.end() && !it->second.empty() && it->second.back() == id) it->second.pop_back();
    }

    bool is_binding_discharged(const BindingMeta &m, const BindingStatus &bs, bool proc_exit) const {
      if (!m.is_linear || m.is_ref_param) return true;
      if (bs.state == LState::Moved || bs.state == LState::DeferredConsume) return true;
      if (m.all_linear_fields != 0 && !(m.type && m.type->kind == TypeKind::struct_ && m.type->struct_decl && m.type->struct_decl->linear)) {
        if ((bs.moved_fields & m.all_linear_fields) == m.all_linear_fields) return true;
      }
      if (proc_exit && m.is_consume_param) {
        if (m.all_linear_fields == 0) return true;
        if ((bs.moved_fields & m.all_linear_fields) == m.all_linear_fields) return true;
      }
      return false;
    }

    void check_unwound_scopes(const FlowState &st, int min_keep_scope, Loc exit_loc, const char *exit_kind,
                              bool proc_exit) {
      if (st.unreachable) return;
      for (const BindingMeta &m : bindings) {
        if (lookup(m.name) != m.id) continue;
        if (m.scope_depth <= min_keep_scope) continue;
        if ((size_t)m.id >= st.slots.size()) continue;
        const BindingStatus &bs = st.slots[(size_t)m.id];
        if (!is_binding_discharged(m, bs, proc_exit)) {
          report(exit_loc, "E0926",
                 "move-only @linear binding '" + m.name + "' (declared at line " +
                     std::to_string(m.decl_loc.line) + ") goes out of scope unconsumed on " + exit_kind,
                 "pass '" + m.name + "' to a consumer, return it, or register cleanup with 'defer'");
        }
      }
    }

    void pop_scope_normal(FlowState &st, int leaving_scope, Loc end_loc, const std::vector<int> &declared_ids) {
      if (!st.unreachable) {
        for (int id : declared_ids) {
          const BindingMeta &m = bindings[(size_t)id];
          const BindingStatus &bs = st.slots[(size_t)id];
          if (!is_binding_discharged(m, bs, leaving_scope == 0)) {
            report(end_loc, "E0926",
                   "move-only @linear binding '" + m.name + "' (declared at line " +
                       std::to_string(m.decl_loc.line) + ") goes out of scope unconsumed at block exit",
                   "pass '" + m.name + "' to a consumer, return it, or register cleanup with 'defer'");
          }
        }
        // Defers registered in `leaving_scope` on outer bindings execute now as the block exits!
        for (size_t i = 0; i < st.slots.size() && i < bindings.size(); i++) {
          if (bindings[i].scope_depth < leaving_scope && st.slots[i].state == LState::DeferredConsume &&
              st.slots[i].defer_scope_depth == leaving_scope) {
            st.slots[i].state = LState::Moved;
          }
        }
      }
      for (auto it = declared_ids.rbegin(); it != declared_ids.rend(); ++it) {
        undeclare(bindings[(size_t)*it].name, *it);
      }
    }

    FlowState join_flows(const FlowState &a, const FlowState &b, Loc join_loc, const char *construct_name) {
      if (a.unreachable && b.unreachable) return a;
      if (a.unreachable) return b;
      if (b.unreachable) return a;
      FlowState out = a;
      size_t n = std::max(a.slots.size(), b.slots.size());
      out.slots.resize(n);
      for (size_t i = 0; i < n && i < bindings.size(); i++) {
        const BindingMeta &m = bindings[i];
        if (!m.is_linear || m.is_ref_param || m.scope_depth > current_scope) continue;
        BindingStatus sa = i < a.slots.size() ? a.slots[i] : BindingStatus{};
        BindingStatus sb = i < b.slots.size() ? b.slots[i] : BindingStatus{};
        bool cons_a = (sa.state == LState::Moved || sa.state == LState::DeferredConsume);
        bool cons_b = (sb.state == LState::Moved || sb.state == LState::DeferredConsume);
        if (cons_a != cons_b || sa.moved_fields != sb.moved_fields) {
          report(join_loc, "E0926",
                 "branches of " + std::string(construct_name) + " disagree on whether @linear binding '" + m.name +
                     "' (declared at line " + std::to_string(m.decl_loc.line) + ") is consumed",
                 "consume or move '" + m.name + "' on every continuing branch, or consume it after the branch");
          out.slots[i].state = LState::Moved;
          out.slots[i].witness_loc = cons_a ? sa.witness_loc : sb.witness_loc;
          out.slots[i].moved_fields = sa.moved_fields | sb.moved_fields;
        } else if (sa.state == LState::DeferredConsume && sb.state == LState::DeferredConsume) {
          out.slots[i] = sa;
        } else if (cons_a) {
          out.slots[i].state = LState::Moved;
          out.slots[i].witness_loc = sa.witness_loc.line ? sa.witness_loc : sb.witness_loc;
          out.slots[i].moved_fields = sa.moved_fields | sb.moved_fields;
        } else {
          out.slots[i] = sa;
        }
      }
      return out;
    }

    void check_place_not_ref_mutated(const Expr *target) {
      const Expr *cur = target;
      while (cur && (cur->kind == ExprKind::field || cur->kind == ExprKind::index || cur->kind == ExprKind::slice))
        cur = cur->lhs;
      if (cur && cur->kind == ExprKind::ident && !cur->constant) {
        int id = lookup(to_std(cur->text));
        if (id >= 0 && bindings[(size_t)id].is_ref_param) {
          report(target->loc, "E0925",
                 "cannot mutate borrowed 'ref' parameter '" + bindings[(size_t)id].name + "'",
                 "'ref' parameters provide read-only non-consuming access");
        }
      }
    }

    // Borrowed read-only inspection (e.g. `ref` argument, `ticket.slot` non-linear field read, `is_ok(res)`).
    void eval_borrow_read(const Expr *e, FlowState &st) {
      if (!e || st.unreachable) return;
      if (!type_is_linear(e->type)) {
        eval_non_linear(e, st);
        return;
      }
      if (e->kind == ExprKind::ident && !e->constant) {
        int id = lookup(to_std(e->text));
        if (id >= 0) {
          const BindingMeta &m = bindings[(size_t)id];
          const BindingStatus &bs = st.slots[(size_t)id];
          if (bs.state == LState::Moved) {
            report(e->loc, "E0925",
                   "use of moved @linear value '" + m.name + "' (moved at line " +
                       std::to_string(bs.witness_loc.line) + ")",
                   "inspect '" + m.name + "' before moving it, or pass it by 'ref' instead of value");
          } else if (bs.moved_fields != 0) {
            report(e->loc, "E0925",
                   "cannot borrow '" + m.name + "' after moving out a @linear field");
          }
          return;
        }
      }
      if (e->kind == ExprKind::field && e->lhs) {
        if (e->lhs->kind == ExprKind::ident && !e->lhs->constant) {
          int id = lookup(to_std(e->lhs->text));
          if (id >= 0) {
            const BindingMeta &m = bindings[(size_t)id];
            const BindingStatus &bs = st.slots[(size_t)id];
            if (bs.state == LState::Moved ||
                (e->field_index >= 0 && e->field_index < 64 && (bs.moved_fields & (uint64_t(1) << e->field_index)))) {
              report(e->loc, "E0925",
                     "use of moved @linear field '" + m.name + "." + to_std(e->text) + "'");
            }
            return;
          }
        }
        eval_borrow_read(e->lhs, st);
        return;
      }
      if (e->kind == ExprKind::index && e->lhs) {
        eval_borrow_read(e->lhs, st);
        eval_non_linear(e->rhs, st);
        return;
      }
      // Otherwise `e` is a temporary RValue of @linear type (e.g. `is_ok(alloc_page(pool))` or `alloc_page(pool)` passed to `ref`):
      // evaluate its subexpressions and report E0926 because the temporary RValue itself is dropped after the borrow!
      eval_value(e, st);
      report(e->loc, "E0926",
             "temporary @linear value of type '" + std::string(type_name(e->type)) +
                 "' is only borrowed and then dropped without being consumed",
             "bind the @linear value to a local variable first and consume it");
    }

    // Evaluates an expression whose result is non-linear (scalar / ordinary struct / view), checking any linear sub-operations.
    void eval_non_linear(const Expr *e, FlowState &st) {
      if (!e || st.unreachable) return;
      if (type_contains_linear_view(e->type)) {
        report(e->loc, "E0927",
               "slice view '" + std::string(type_name(e->type)) + "' cannot hold move-only @linear elements",
               "slices copy elements freely; store copyable state in slices and pass @linear tickets explicitly");
      }
      switch (e->kind) {
        case ExprKind::int_lit:
        case ExprKind::float_lit:
        case ExprKind::bool_lit:
        case ExprKind::string_lit:
        case ExprKind::enum_value:
        case ExprKind::null_:
        case ExprKind::ct_value:
        case ExprKind::ident:
          return;
        case ExprKind::field:
          // Reading a non-linear field (e.g. `ticket.slot` or `slice.count`) borrows `e->lhs` without moving it!
          if (e->lhs && type_is_linear(e->lhs->type)) {
            eval_borrow_read(e->lhs, st);
          } else {
            eval_non_linear(e->lhs, st);
          }
          return;
        case ExprKind::index:
          if (e->lhs && type_is_linear(e->lhs->type)) eval_borrow_read(e->lhs, st);
          else eval_non_linear(e->lhs, st);
          eval_non_linear(e->rhs, st);
          return;
        case ExprKind::slice:
          if (e->lhs && type_is_linear(e->lhs->type)) {
            report(e->loc, "E0927",
                   "cannot take a slice view over move-only @linear storage",
                   "slices allow implicit element copies; keep @linear values in owned bindings");
          } else {
            eval_non_linear(e->lhs, st);
          }
          eval_non_linear(e->rhs, st);
          eval_non_linear(e->third, st);
          return;
        case ExprKind::call: {
          if (e->byte_intrinsic == ByteIntrinsic::is_ok || e->byte_intrinsic == ByteIntrinsic::is_err) {
            if (e->args.count == 1) eval_borrow_read(e->args[0], st);
            return;
          }
          int moved_in_this_call = 0;
          for (int32_t i = 0; i < e->args.count; i++) {
            const Expr *arg = e->args[i];
            uint8_t pmode = (e->proc && i < e->proc->params.count) ? e->proc->params[i].mode : 0;
            if (pmode == 2) {
              eval_borrow_read(arg, st);
            } else if (arg && type_is_linear(arg->type)) {
              eval_value(arg, st);
              moved_in_this_call++;
              pending_call_moves++;
            } else {
              eval_non_linear(arg, st);
            }
          }
          pending_call_moves -= moved_in_this_call;
          return;
        }
        case ExprKind::try_: {
          // `try sub` where `e->type` (Ok payload) is non-linear, while `sub` itself may be `Result(NonLinear, LinearErr)`
          // OR `try` may unwind early while outer @linear locals are still Live!
          if (e->lhs && type_is_linear(e->lhs->type)) eval_value(e->lhs, st);
          else eval_non_linear(e->lhs, st);
          if (pending_call_moves > 0) {
            report(e->loc, "E0926",
                   "early-return 'try' inside call arguments may leak an already-moved @linear argument",
                   "bind the fallible 'try' expression to a local before moving @linear arguments into the call");
          }
          check_unwound_scopes(st, -1, e->loc, "'try' early-return", true);
          return;
        }
        case ExprKind::or_else: {
          if (e->lhs && e->lhs->type && e->lhs->type->kind == TypeKind::result &&
              type_is_linear(e->lhs->type->sum_error)) {
            report(e->loc, "E0926",
                   "'or_else' would discard @linear error payload of type '" +
                       std::string(type_name(e->lhs->type->sum_error)) + "'",
                   "unpack the Result with 'switch' so both ok and err payloads are handled");
          }
          if (e->lhs && type_is_linear(e->lhs->type)) eval_value(e->lhs, st);
          else eval_non_linear(e->lhs, st);
          FlowState ok_branch = st;
          FlowState fallback_branch = st;
          eval_non_linear(e->rhs, fallback_branch);
          st = join_flows(ok_branch, fallback_branch, e->loc, "'or_else'");
          return;
        }
        case ExprKind::ifx: {
          eval_non_linear(e->lhs, st);
          FlowState t_branch = st;
          FlowState e_branch = st;
          eval_non_linear(e->rhs, t_branch);
          eval_non_linear(e->third, e_branch);
          st = join_flows(t_branch, e_branch, e->loc, "'ifx'");
          return;
        }
        case ExprKind::binary:
          if (e->op == Tok::andand || e->op == Tok::oror) {
            eval_non_linear(e->lhs, st);
            FlowState short_branch = st;
            FlowState rhs_branch = st;
            eval_non_linear(e->rhs, rhs_branch);
            st = join_flows(short_branch, rhs_branch, e->loc, e->op == Tok::andand ? "'&&'" : "'||'");
            return;
          }
          eval_non_linear(e->lhs, st);
          eval_non_linear(e->rhs, st);
          return;
        case ExprKind::struct_lit:
          for (const FieldInit &fi : e->fields) eval_non_linear(fi.value, st);
          return;
        case ExprKind::array_lit:
          for (const Expr *a : e->args) eval_non_linear(a, st);
          return;
        default:
          eval_non_linear(e->lhs, st);
          eval_non_linear(e->rhs, st);
          eval_non_linear(e->third, st);
          for (const Expr *a : e->args) eval_non_linear(a, st);
          for (const FieldInit &fi : e->fields) eval_non_linear(fi.value, st);
          return;
      }
    }

    // Evaluates an expression `e` of @linear type as an owned value (consuming/moving its source).
    void eval_value(const Expr *e, FlowState &st) {
      if (!e || st.unreachable) return;
      if (!type_is_linear(e->type)) {
        eval_non_linear(e, st);
        return;
      }
      switch (e->kind) {
        case ExprKind::ident: {
          if (e->constant) {
            report(e->loc, "E0927",
                   "cannot copy global @linear constant '" + to_std(e->text) + "'");
            return;
          }
          int id = lookup(to_std(e->text));
          if (id < 0) return;
          const BindingMeta &m = bindings[(size_t)id];
          BindingStatus &bs = st.slots[(size_t)id];
          if (m.is_ref_param) {
            report(e->loc, "E0925",
                   "cannot move or copy borrowed 'ref' @linear parameter '" + m.name + "'",
                   "pass '" + m.name + "' only to 'ref' parameters or inspect its non-linear fields");
            return;
          }
          if (transaction_scope >= 0 && m.scope_depth <= transaction_scope && !in_defer) {
            report(e->loc, "E0927",
                   "cannot move or capture outer @linear binding '" + m.name + "' inside #transaction",
                   "#transaction rolls back by value snapshot; keep @linear ownership transitions outside #transaction");
            return;
          }
          if (bs.state == LState::Moved) {
            report(e->loc, "E0925",
                   "use of moved @linear value '" + m.name + "' (previously moved at line " +
                       std::to_string(bs.witness_loc.line) + ")",
                   "each @linear value may be moved or consumed at most once");
            return;
          }
          if (bs.state == LState::DeferredConsume) {
            report(e->loc, "E0925",
                   "cannot move @linear value '" + m.name +
                       "' because it is already scheduled for consumption by 'defer' at line " +
                       std::to_string(bs.witness_loc.line),
                   "remove either the explicit move or the 'defer' cleanup so '" + m.name + "' is consumed once");
            return;
          }
          if (bs.moved_fields != 0) {
            report(e->loc, "E0925",
                   "cannot move '" + m.name + "' as a whole after moving out one of its @linear fields");
            return;
          }
          bs.state = LState::Moved;
          bs.witness_loc = e->loc;
          return;
        }
        case ExprKind::field: {
          if (e->lhs && e->lhs->kind == ExprKind::ident && !e->lhs->constant) {
            int id = lookup(to_std(e->lhs->text));
            if (id >= 0 && e->field_index >= 0 && e->field_index < 64) {
              const BindingMeta &m = bindings[(size_t)id];
              BindingStatus &bs = st.slots[(size_t)id];
              if (m.is_ref_param) {
                report(e->loc, "E0925",
                       "cannot move @linear field '" + to_std(e->text) + "' out of borrowed 'ref' parameter '" + m.name + "'");
                return;
              }
              if (m.type && m.type->kind == TypeKind::struct_ && m.type->struct_decl &&
                  m.type->struct_decl->linear && !m.is_consume_param) {
                report(e->loc, "E0925",
                       "cannot move @linear field '" + to_std(e->text) + "' out of @linear struct '" + m.name +
                           "' outside a 'consume' destructor procedure",
                       "pass '" + m.name + "' to a 'consume' procedure to unpack its inner @linear fields");
                return;
              }
              if (transaction_scope >= 0 && m.scope_depth <= transaction_scope && !in_defer) {
                report(e->loc, "E0927",
                       "cannot move @linear field out of outer binding '" + m.name + "' inside #transaction");
                return;
              }
              uint64_t bit = uint64_t(1) << e->field_index;
              if (bs.state == LState::Moved || (bs.moved_fields & bit)) {
                report(e->loc, "E0925",
                       "use of already-moved @linear field '" + m.name + "." + to_std(e->text) + "'");
                return;
              }
              if (bs.state == LState::DeferredConsume) {
                report(e->loc, "E0925",
                       "cannot move @linear field '" + m.name + "." + to_std(e->text) +
                           "' while '" + m.name + "' is scheduled for 'defer' cleanup");
                return;
              }
              bs.moved_fields |= bit;
              bs.witness_loc = e->loc;
              if (m.all_linear_fields != 0 && (bs.moved_fields & m.all_linear_fields) == m.all_linear_fields &&
                  !(m.type->struct_decl && m.type->struct_decl->linear)) {
                bs.state = LState::Moved;
              }
              return;
            }
          }
          if (e->lhs) eval_non_linear(e->lhs, st);
          report(e->loc, "E0925",
                 "cannot copy or move @linear field '" + to_std(e->text) + "' out of aggregate or union expression",
                 "unpack union/Result/optional variants with 'switch'");
          return;
        }
        case ExprKind::index:
          eval_borrow_read(e->lhs, st);
          eval_non_linear(e->rhs, st);
          report(e->loc, "E0925",
                 "cannot implicitly copy move-only @linear element out of array or slice",
                 "arrays and slices cannot duplicate @linear elements on index read");
          return;
        case ExprKind::call: {
          int moved_in_this_call = 0;
          for (int32_t i = 0; i < e->args.count; i++) {
            const Expr *arg = e->args[i];
            uint8_t pmode = (e->proc && i < e->proc->params.count) ? e->proc->params[i].mode : 0;
            if (pmode == 2) {
              eval_borrow_read(arg, st);
            } else if (arg && type_is_linear(arg->type)) {
              eval_value(arg, st);
              moved_in_this_call++;
              pending_call_moves++;
            } else {
              eval_non_linear(arg, st);
            }
          }
          pending_call_moves -= moved_in_this_call;
          return;
        }
        case ExprKind::struct_lit: {
          uint64_t need_mask = struct_linear_field_mask(e->type);
          uint64_t got_mask = 0;
          for (const FieldInit &fi : e->fields) {
            if (fi.field >= 0 && fi.field < 64) got_mask |= (uint64_t(1) << fi.field);
            if (fi.value && type_is_linear(fi.value->type)) eval_value(fi.value, st);
            else eval_non_linear(fi.value, st);
          }
          if ((need_mask & ~got_mask) != 0) {
            report(e->loc, "E0927",
                   "struct literal for '" + std::string(type_name(e->type)) +
                       "' omits a move-only @linear field (default initialization is not permitted)",
                   "provide every @linear field explicitly in the struct literal");
          }
          return;
        }
        case ExprKind::array_lit: {
          if (e->type && e->type->kind == TypeKind::array && e->args.count < e->type->length) {
            report(e->loc, "E0927",
                   "array literal of @linear element type '" + std::string(type_name(e->type->elem)) +
                       "' cannot default-fill omitted elements");
          }
          for (const Expr *a : e->args) {
            if (a && type_is_linear(a->type)) eval_value(a, st);
            else eval_non_linear(a, st);
          }
          return;
        }
        case ExprKind::some:
        case ExprKind::sum:
        case ExprKind::cast:
        case ExprKind::unary:
          if (e->lhs && type_is_linear(e->lhs->type)) eval_value(e->lhs, st);
          else eval_non_linear(e->lhs, st);
          return;
        case ExprKind::try_: {
          eval_value(e->lhs, st);
          if (pending_call_moves > 0) {
            report(e->loc, "E0926",
                   "early-return 'try' inside call arguments may leak an already-moved @linear argument",
                   "bind the fallible 'try' expression to a local before moving @linear arguments into the call");
          }
          check_unwound_scopes(st, -1, e->loc, "'try' early-return", true);
          return;
        }
        case ExprKind::or_else: {
          if (e->lhs && e->lhs->type && e->lhs->type->kind == TypeKind::result &&
              type_is_linear(e->lhs->type->sum_error)) {
            report(e->loc, "E0926",
                   "'or_else' would discard @linear error payload of type '" +
                       std::string(type_name(e->lhs->type->sum_error)) + "'",
                   "unpack the Result with 'switch' so both ok and err payloads are handled");
          }
          eval_value(e->lhs, st);
          FlowState ok_branch = st;
          FlowState fallback_branch = st;
          eval_value(e->rhs, fallback_branch);
          st = join_flows(ok_branch, fallback_branch, e->loc, "'or_else'");
          return;
        }
        case ExprKind::ifx: {
          eval_non_linear(e->lhs, st);
          FlowState t_branch = st;
          FlowState e_branch = st;
          eval_value(e->rhs, t_branch);
          eval_value(e->third, e_branch);
          st = join_flows(t_branch, e_branch, e->loc, "'ifx'");
          return;
        }
        case ExprKind::null_:
          return;
        default:
          eval_non_linear(e, st);
          return;
      }
    }

    Type switch_arm_payload_type(Type scrutinee_ty, const SwitchCase *arm) const {
      if (!scrutinee_ty || !arm) return &T_VOID;
      if (scrutinee_ty->kind == TypeKind::result) {
        if (str_eq(arm->name, "ok")) return scrutinee_ty->elem;
        if (str_eq(arm->name, "err")) return scrutinee_ty->sum_error;
      } else if (scrutinee_ty->kind == TypeKind::optional) {
        if (str_eq(arm->name, "some")) return scrutinee_ty->elem;
      } else if (scrutinee_ty->kind == TypeKind::union_ && scrutinee_ty->union_decl) {
        for (const UnionVariant &v : scrutinee_ty->union_decl->variants) {
          if (str_eq(v.name, arm->name) || v.ordinal == arm->tag_value) return v.type ? v.type : &T_VOID;
        }
      }
      return &T_VOID;
    }

    void check_block_stmts(Slice<Stmt *> stmts, Loc block_loc, FlowState &st, const std::vector<int> &predeclared) {
      std::vector<int> declared = predeclared;
      for (int32_t i = 0; i < stmts.count; i++) {
        check_stmt(stmts[i], st, &declared);
      }
      pop_scope_normal(st, current_scope, block_loc, declared);
    }

    void check_stmt(const Stmt *s, FlowState &st, std::vector<int> *block_decls = nullptr) {
      if (!s || st.unreachable) return;
      switch (s->kind) {
        case StmtKind::block: {
          current_scope++;
          check_block_stmts(s->body, s->loc, st, {});
          current_scope--;
          break;
        }
        case StmtKind::var: {
          if (type_contains_linear_view(s->type)) {
            report(s->loc, "E0927",
                   "local '" + to_std(s->name) + "' cannot have slice view type '" + std::string(type_name(s->type)) +
                       "' over move-only @linear elements");
          }
          if (type_is_linear(s->type)) {
            if (!s->expr || s->uninit) {
              report(s->loc, "E0927",
                     s->uninit
                         ? ("cannot leave move-only @linear binding '" + to_std(s->name) + "' uninitialized ('= ---')")
                         : ("cannot default-initialize move-only @linear binding '" + to_std(s->name) +
                            "' of type '" + std::string(type_name(s->type)) + "'"),
                     "initialize '" + to_std(s->name) + "' with an explicit @linear constructor or call");
            } else {
              eval_value(s->expr, st);
            }
          } else if (s->expr) {
            eval_non_linear(s->expr, st);
          }
          int id = declare(to_std(s->name), s->type, s->loc, st);
          if (block_decls) block_decls->push_back(id);
          break;
        }
        case StmtKind::assign: {
          check_place_not_ref_mutated(s->target);
          if (s->target && type_is_linear(s->target->type)) {
            if (s->target->kind == ExprKind::ident && !s->target->constant) {
              int id = lookup(to_std(s->target->text));
              if (id >= 0) {
                const BindingMeta &m = bindings[(size_t)id];
                if (transaction_scope >= 0 && m.scope_depth <= transaction_scope && !in_defer) {
                  report(s->loc, "E0927",
                         "cannot reassign outer @linear binding '" + m.name + "' inside #transaction");
                }
                // Evaluate RHS first so `x = consume_and_new(x)` sees `x`'s pre-assignment state!
                eval_value(s->expr, st);
                if (!st.unreachable) {
                  BindingStatus &bs = st.slots[(size_t)id];
                  if (!is_binding_discharged(m, bs, false)) {
                    report(s->loc, "E0926",
                           "assigning to '" + m.name + "' overwrites an unconsumed @linear value (declared at line " +
                               std::to_string(m.decl_loc.line) + ")",
                           "consume the previous value of '" + m.name + "' before reassigning it");
                  } else if (bs.state == LState::DeferredConsume) {
                    report(s->loc, "E0925",
                           "cannot reassign '" + m.name + "' while scheduled for cleanup by 'defer' at line " +
                               std::to_string(bs.witness_loc.line));
                  }
                  bs.state = LState::Live;
                  bs.witness_loc = s->loc;
                  bs.moved_fields = 0;
                }
                break;
              }
            } else if (s->target->kind == ExprKind::index) {
              eval_non_linear(s->target->lhs, st);
              eval_non_linear(s->target->rhs, st);
              eval_value(s->expr, st);
              report(s->loc, "E0927",
                     "cannot store move-only @linear value into an indexed array or slice slot",
                     "use a dedicated linear container or SlabPool instead of indexed slice/array assignment");
              break;
            } else if (s->target->kind == ExprKind::field && s->target->lhs &&
                       s->target->lhs->kind == ExprKind::ident && !s->target->lhs->constant) {
              int id = lookup(to_std(s->target->lhs->text));
              if (id >= 0 && s->target->field_index >= 0 && s->target->field_index < 64) {
                const BindingMeta &m = bindings[(size_t)id];
                uint64_t bit = uint64_t(1) << s->target->field_index;
                eval_value(s->expr, st);
                if (!st.unreachable) {
                  BindingStatus &bs = st.slots[(size_t)id];
                  if (bs.state != LState::Moved && !(bs.moved_fields & bit)) {
                    report(s->loc, "E0926",
                           "assigning to '" + m.name + "." + to_std(s->target->text) +
                               "' overwrites an unconsumed @linear field");
                  }
                  bs.moved_fields &= ~bit;
                  bs.state = LState::Live;
                }
                break;
              }
            }
            eval_value(s->expr, st);
          } else {
            eval_non_linear(s->target, st);
            eval_non_linear(s->expr, st);
          }
          break;
        }
        case StmtKind::expr: {
          if (s->expr && type_is_linear(s->expr->type)) {
            eval_value(s->expr, st);
            if (!st.unreachable) {
              report(s->loc, "E0926",
                     s->uninit ? ("cannot discard move-only @linear value of type '" +
                                  std::string(type_name(s->expr->type)) + "' with '_ = ...'")
                               : ("move-only @linear return value of type '" +
                                  std::string(type_name(s->expr->type)) + "' is ignored without being consumed"),
                     "bind the @linear value and pass it to a consumer, return it, or unpack it with 'switch'");
            }
          } else {
            eval_non_linear(s->expr, st);
          }
          break;
        }
        case StmtKind::assert_: {
          eval_non_linear(s->expr, st);
          if (expr_is_const_false(s->expr)) st.unreachable = true;
          break;
        }
        case StmtKind::ret: {
          if (s->expr) {
            if (type_is_linear(s->expr->type)) eval_value(s->expr, st);
            else eval_non_linear(s->expr, st);
          }
          check_unwound_scopes(st, -1, s->loc, "'return'", true);
          st.unreachable = true;
          break;
        }
        case StmtKind::break_: {
          check_unwound_scopes(st, loop_scope, s->loc, "'break'", false);
          st.unreachable = true;
          break;
        }
        case StmtKind::continue_: {
          check_unwound_scopes(st, continue_target_scope, s->loc, "'continue'", false);
          st.unreachable = true;
          break;
        }
        case StmtKind::defer: {
          if (!s->then_) break;
          FlowState defer_st = st;
          bool prev_defer = in_defer;
          int prev_encl = defer_enclosing_scope;
          in_defer = true;
          defer_enclosing_scope = current_scope;
          check_stmt(s->then_, defer_st);
          in_defer = prev_defer;
          defer_enclosing_scope = prev_encl;
          // Any outer live binding consumed on all paths of the defer block transitions to DeferredConsume!
          for (size_t i = 0; i < st.slots.size() && i < defer_st.slots.size() && i < bindings.size(); i++) {
            const BindingMeta &m = bindings[i];
            if (!m.is_linear || m.is_ref_param || m.scope_depth > current_scope) continue;
            if (st.slots[i].state == LState::Live && defer_st.slots[i].state == LState::Moved) {
              st.slots[i].state = LState::DeferredConsume;
              st.slots[i].witness_loc = s->loc;
              st.slots[i].defer_scope_depth = current_scope;
            }
          }
          break;
        }
        case StmtKind::if_: {
          eval_non_linear(s->expr, st);
          FlowState then_st = st;
          FlowState else_st = st;
          check_stmt(s->then_, then_st);
          if (s->else_) check_stmt(s->else_, else_st);
          st = join_flows(then_st, else_st, s->loc, "'if'");
          break;
        }
        case StmtKind::switch_: {
          Type scrut_ty = s->expr ? s->expr->type : &T_INVALID;
          if (s->expr && type_is_linear(scrut_ty)) eval_value(s->expr, st);
          else eval_non_linear(s->expr, st);
          if (st.unreachable || s->cases.count == 0) break;

          bool have_joined = false;
          FlowState joined;
          joined.unreachable = true;
          for (int32_t i = 0; i < s->cases.count; i++) {
            const SwitchCase *arm = s->cases[i];
            FlowState arm_st = st;
            eval_non_linear(arm->enum_pattern, arm_st);
            Type payload_ty = switch_arm_payload_type(scrut_ty, arm);
            current_scope++;
            std::vector<int> arm_decls;
            if (type_is_linear(payload_ty)) {
              if (!arm->binding) {
                report(arm->loc, "E0926",
                       "switch arm '" + to_std(arm->name) + "' drops @linear payload of type '" +
                           std::string(type_name(payload_ty)) + "' without binding and consuming it",
                       "bind the payload ('case " + to_std(arm->name) + "(val)') and consume 'val'");
              } else if (str_eq(arm->binding->name, "_")) {
                report(arm->binding->loc, "E0926",
                       "cannot discard @linear payload with '_' in switch arm '" + to_std(arm->name) + "'",
                       "bind the payload to a named variable and consume it");
              } else {
                int bid = declare(to_std(arm->binding->name), arm->binding->type, arm->binding->loc, arm_st);
                arm_decls.push_back(bid);
              }
            } else if (arm->binding && !str_eq(arm->binding->name, "_")) {
              int bid = declare(to_std(arm->binding->name), arm->binding->type, arm->binding->loc, arm_st);
              arm_decls.push_back(bid);
            }
            if (arm->body && arm->body->kind == StmtKind::block) {
              check_block_stmts(arm->body->body, arm->body->loc, arm_st, arm_decls);
            } else {
              check_stmt(arm->body, arm_st);
              pop_scope_normal(arm_st, current_scope, arm->loc, arm_decls);
            }
            current_scope--;
            if (!have_joined) {
              joined = arm_st;
              have_joined = true;
            } else {
              joined = join_flows(joined, arm_st, s->loc, "'switch'");
            }
          }
          if (have_joined) st = joined;
          break;
        }
        case StmtKind::while_: {
          int prev_loop = loop_scope;
          int prev_cont = continue_target_scope;
          loop_scope = current_scope;
          continue_target_scope = current_scope;

          eval_non_linear(s->expr, st);
          for (const Expr *d : s->decreases) eval_non_linear(d, st);
          for (const ContractClause &inv : s->invariants) eval_non_linear(inv.expr, st);
          FlowState pre_loop = st;

          // Pass 1: check single-iteration body transitions.
          FlowState iter1 = pre_loop;
          check_stmt(s->then_, iter1);

          // Pass 2: if loop back-edge is reachable, check second iteration to catch loop-carried double-move (E0925).
          if (!iter1.unreachable) {
            FlowState iter2 = iter1;
            eval_non_linear(s->expr, iter2);
            for (const Expr *d : s->decreases) eval_non_linear(d, iter2);
            for (const ContractClause &inv : s->invariants) eval_non_linear(inv.expr, iter2);
            check_stmt(s->then_, iter2);
          }

          bool cond_always_true = s->expr && s->expr->kind == ExprKind::bool_lit && s->expr->int_value != 0;
          if (!cond_always_true) {
            st = join_flows(pre_loop, iter1, s->loc, "'while' loop");
          } else {
            st = iter1;
          }
          loop_scope = prev_loop;
          continue_target_scope = prev_cont;
          break;
        }
        case StmtKind::for_range: {
          eval_non_linear(s->expr, st);
          eval_non_linear(s->expr2, st);
          int prev_loop = loop_scope;
          int prev_cont = continue_target_scope;
          loop_scope = current_scope;

          FlowState pre_loop = st;
          current_scope++;
          continue_target_scope = current_scope;
          std::vector<int> loop_decls;
          int cid = declare(to_std(s->name), s->type, s->loc, pre_loop);
          loop_decls.push_back(cid);
          for (const ContractClause &inv : s->invariants) eval_non_linear(inv.expr, pre_loop);

          FlowState iter1 = pre_loop;
          if (s->then_ && s->then_->kind == StmtKind::block) {
            for (int32_t i = 0; i < s->then_->body.count; i++) check_stmt(s->then_->body[i], iter1);
          } else {
            check_stmt(s->then_, iter1);
          }
          if (!iter1.unreachable) {
            FlowState iter2 = iter1;
            if (s->then_ && s->then_->kind == StmtKind::block) {
              for (int32_t i = 0; i < s->then_->body.count; i++) check_stmt(s->then_->body[i], iter2);
            } else {
              check_stmt(s->then_, iter2);
            }
          }
          pop_scope_normal(pre_loop, current_scope, s->loc, loop_decls);
          current_scope--;
          st = join_flows(st, iter1, s->loc, "'for' loop");
          loop_scope = prev_loop;
          continue_target_scope = prev_cont;
          break;
        }
        case StmtKind::for_each: {
          if (s->expr && type_is_linear(s->expr->type)) {
            eval_borrow_read(s->expr, st);
            report(s->loc, "E0925",
                   "cannot iterate by copy over move-only @linear elements in 'for'",
                   "iterate indices instead without copying @linear elements");
          } else {
            eval_non_linear(s->expr, st);
          }
          int prev_loop = loop_scope;
          int prev_cont = continue_target_scope;
          loop_scope = current_scope;

          FlowState pre_loop = st;
          current_scope++;
          continue_target_scope = current_scope;
          std::vector<int> loop_decls;
          loop_decls.push_back(declare(to_std(s->name), s->type, s->loc, pre_loop));
          if (s->name2.count) loop_decls.push_back(declare(to_std(s->name2), &T_S64, s->name2_loc, pre_loop));
          for (const ContractClause &inv : s->invariants) eval_non_linear(inv.expr, pre_loop);

          FlowState iter1 = pre_loop;
          if (s->then_ && s->then_->kind == StmtKind::block) {
            for (int32_t i = 0; i < s->then_->body.count; i++) check_stmt(s->then_->body[i], iter1);
          } else {
            check_stmt(s->then_, iter1);
          }
          if (!iter1.unreachable) {
            FlowState iter2 = iter1;
            if (s->then_ && s->then_->kind == StmtKind::block) {
              for (int32_t i = 0; i < s->then_->body.count; i++) check_stmt(s->then_->body[i], iter2);
            } else {
              check_stmt(s->then_, iter2);
            }
          }
          pop_scope_normal(pre_loop, current_scope, s->loc, loop_decls);
          current_scope--;
          st = join_flows(st, iter1, s->loc, "'for' loop");
          loop_scope = prev_loop;
          continue_target_scope = prev_cont;
          break;
        }
        case StmtKind::transaction_: {
          int prev_tx = transaction_scope;
          transaction_scope = current_scope;
          check_stmt(s->then_, st);
          transaction_scope = prev_tx;
          break;
        }
        case StmtKind::lease_: {
          eval_non_linear(s->expr, st);
          eval_non_linear(s->expr2, st);
          current_scope++;
          std::vector<int> lease_decls;
          lease_decls.push_back(declare(to_std(s->name), s->type, s->loc, st));
          if (s->then_ && s->then_->kind == StmtKind::block) {
            check_block_stmts(s->then_->body, s->then_->loc, st, lease_decls);
          } else {
            check_stmt(s->then_, st);
            pop_scope_normal(st, current_scope, s->loc, lease_decls);
          }
          current_scope--;
          break;
        }
        case StmtKind::parallel_for: {
          eval_non_linear(s->expr, st);
          eval_non_linear(s->expr2, st);
          eval_non_linear(s->target, st);
          int prev_loop = loop_scope;
          loop_scope = current_scope;
          FlowState pre_pf = st;
          current_scope++;
          std::vector<int> pf_decls;
          for (const Stmt *vs : s->body)
            if (vs) pf_decls.push_back(declare(to_std(vs->name), vs->type, vs->loc, pre_pf));
          FlowState iter1 = pre_pf;
          if (s->then_ && s->then_->kind == StmtKind::block) {
            check_block_stmts(s->then_->body, s->then_->loc, iter1, pf_decls);
          } else {
            check_stmt(s->then_, iter1);
            pop_scope_normal(iter1, current_scope, s->loc, pf_decls);
          }
          current_scope--;
          st = join_flows(st, iter1, s->loc, "'parallel_for'");
          loop_scope = prev_loop;
          break;
        }
      }
    }

    // Check #requires / #ensures clauses: observer context (`old(linear)` -> E0927; parameters & `result` are read-only borrows, cannot move).
    void check_contract_expr(const Expr *e) {
      if (!e) return;
      if (e->kind == ExprKind::old_) {
        if (type_is_linear(e->type)) {
          report(e->loc, "E0927",
                 "old(expr) cannot snapshot move-only @linear value of type '" +
                     std::string(type_name(e->type)) + "'",
                 "snapshot non-linear scalar or value fields instead (e.g. old(ticket.slot) or old(ticket.epoch))");
        }
        check_contract_expr(e->lhs);
        return;
      }
      if (e->kind == ExprKind::call && e->proc) {
        for (int32_t i = 0; i < e->args.count; i++) {
          const Expr *arg = e->args[i];
          uint8_t pmode = i < e->proc->params.count ? e->proc->params[i].mode : 0;
          if (pmode != 2 && arg && type_is_linear(arg->type)) {
            report(arg->loc, "E0925",
                   "contract expression cannot move or consume @linear value '" +
                       (arg->kind == ExprKind::ident ? to_std(arg->text) : std::string(type_name(arg->type))) + "'",
                   "contracts are read-only observers; inspect non-linear fields or call 'ref' helpers");
          }
          check_contract_expr(arg);
        }
        return;
      }
      check_contract_expr(e->lhs);
      check_contract_expr(e->rhs);
      check_contract_expr(e->third);
      for (const Expr *a : e->args) check_contract_expr(a);
      for (const FieldInit &fi : e->fields) check_contract_expr(fi.value);
    }

    void run() {
      for (const Param &prm : proc->params) {
        if (type_contains_linear_view(prm.type)) {
          report(prm.loc, "E0927",
                 "parameter '" + to_std(prm.name) + "' cannot have slice view type '" +
                     std::string(type_name(prm.type)) + "' over move-only @linear elements");
        }
      }
      if (type_contains_linear_view(proc->ret)) {
        report(proc->loc, "E0927",
               "return type '" + std::string(type_name(proc->ret)) +
                   "' cannot be a slice view over move-only @linear elements");
      }
      for (const ContractClause &cc : proc->contracts) check_contract_expr(cc.expr);
      if (proc->foreign || !proc->body) return;

      FlowState st;
      current_scope = 0;
      std::vector<int> param_ids;
      for (const Param &prm : proc->params) {
        int id = declare(to_std(prm.name), prm.type, prm.loc, st, prm.mode == 2, prm.mode == 1);
        param_ids.push_back(id);
      }
      if (proc->body->kind == StmtKind::block) {
        check_block_stmts(proc->body->body, proc->loc, st, param_ids);
      } else {
        check_stmt(proc->body, st);
        pop_scope_normal(st, 0, proc->loc, param_ids);
      }
    }
  };

  void check_proc(const ProcDecl *p) {
    if (!p || p->generic) return;
    ProcAnalyzer pa;
    pa.self = this;
    pa.proc = p;
    pa.run();
  }
};

}  // namespace

bool type_is_linear(Type t) {
  std::set<Type> seen;
  return type_is_linear_rec(t, seen);
}

bool linear_admit(const File *file, bool goals_mode) {
  if (!file) return true;
  bool any_linear = file->has_linear;
  if (!any_linear) {
    for (const StructDecl *d : file->structs)
      if (d && d->linear) { any_linear = true; break; }
  }
  if (!any_linear) {
    for (const StructDecl *d : file->generic_structs)
      if (d && d->linear) { any_linear = true; break; }
  }
  if (!any_linear) return true;

  LinearChecker checker;
  checker.file = file;
  checker.check_declarations();
  std::unordered_set<const ProcDecl *> failed_origins;
  for (const ProcDecl *p : file->procs) {
    if (p->origin && failed_origins.count(p->origin)) continue;
    checker.suppress_unconsumed = goals_mode && proc_has_hole(p);
    bool before = checker.ok;
    size_t prev_rep = checker.reported.size();
    checker.check_proc(p);
    if ((!checker.ok && before) || checker.reported.size() != prev_rep) {
      if (p->origin) failed_origins.insert(p->origin);
    }
  }
  for (const CheckDecl *c : file->checks) {
    if (c && c->proc) {
      checker.suppress_unconsumed = goals_mode && proc_has_hole(c->proc);
      checker.check_proc(c->proc);
    }
  }
  checker.suppress_unconsumed = false;
  return checker.ok;
}

}  // namespace coax
