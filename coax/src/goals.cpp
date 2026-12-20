// Typed synthesis holes (?_ + coax check --goals [--json] / coax.goals.v1) and E0952 gate (#30).
#include "coax.h"
#include <algorithm>
#include <cstdio>
#include <set>
#include <unordered_map>

namespace coax {

namespace {

bool type_expr_has_hole(const TypeExpr *te) {
  if (!te) return false;
  if (te->kind == TypeExpr::hole) return true;
  if (te->elem && type_expr_has_hole(te->elem)) return true;
  for (const TypeArgument &a : te->args) {
    if (a.type && type_expr_has_hole(a.type)) return true;
  }
  return false;
}

bool expr_has_hole(const Expr *e) {
  if (!e) return false;
  if (e->kind == ExprKind::hole) return true;
  if (e->type_expr && type_expr_has_hole(e->type_expr)) return true;
  if (expr_has_hole(e->lhs) || expr_has_hole(e->rhs) || expr_has_hole(e->third)) return true;
  for (const Expr *a : e->args)
    if (expr_has_hole(a)) return true;
  for (const FieldInit &f : e->fields)
    if (expr_has_hole(f.value)) return true;
  return false;
}

bool stmt_has_hole(const Stmt *s) {
  if (!s) return false;
  if (s->type_expr && type_expr_has_hole(s->type_expr)) return true;
  if (expr_has_hole(s->expr) || expr_has_hole(s->expr2) || expr_has_hole(s->target)) return true;
  for (const ContractClause &inv : s->invariants)
    if (expr_has_hole(inv.expr)) return true;
  for (const Expr *d : s->decreases)
    if (expr_has_hole(d)) return true;
  for (const Stmt *c : s->body)
    if (stmt_has_hole(c)) return true;
  if (stmt_has_hole(s->then_) || stmt_has_hole(s->else_)) return true;
  for (const SwitchCase *arm : s->cases) {
    if (expr_has_hole(arm->enum_pattern) || stmt_has_hole(arm->body)) return true;
  }
  return false;
}

}  // namespace

bool proc_has_hole(const ProcDecl *p) {
  if (!p) return false;
  if (type_expr_has_hole(p->ret_expr)) return true;
  for (const Param &prm : p->params)
    if (type_expr_has_hole(prm.type_expr)) return true;
  for (const ContractClause &c : p->contracts)
    if (expr_has_hole(c.expr)) return true;
  for (const Expr *d : p->decreases)
    if (expr_has_hole(d)) return true;
  return stmt_has_hole(p->body);
}

namespace {

struct GoalScopeVar {
  std::string name;
  Type type = &T_INVALID;
  std::string mutability;    // "immutable", "mutable", "ref", "consume", "read_lease", "write_lease"
  std::string linear_state;  // "none", "live", "moved", "deferred", "borrowed"
  bool is_linear = false;
  int scope_depth = 0;
};

struct GoalRecord {
  std::string hole_id;
  std::string kind;  // "expression" or "type"
  std::string file;
  int32_t line = 0, col = 0, offset = 0;
  Loc raw_loc;
  std::string enclosing_proc;
  Type expected = &T_INVALID;
  std::vector<GoalScopeVar> in_scope;
  std::vector<std::string> facts;
  std::vector<std::string> effects_allowed;
  std::vector<std::string> unconsumed_linear;
};

std::string goal_op_str(Tok op) {
  switch (op) {
    case Tok::plus: return "+";
    case Tok::minus: return "-";
    case Tok::star: return "*";
    case Tok::slash: return "/";
    case Tok::percent: return "%";
    case Tok::amp: return "&";
    case Tok::pipe: return "|";
    case Tok::caret: return "^";
    case Tok::shl: return "<<";
    case Tok::shr: return ">>";
    case Tok::eqeq: return "==";
    case Tok::noteq: return "!=";
    case Tok::lt: return "<";
    case Tok::le: return "<=";
    case Tok::gt: return ">";
    case Tok::ge: return ">=";
    case Tok::andand: return "&&";
    case Tok::oror: return "||";
    default: return "?";
  }
}

std::string goal_expr_str(const Expr *e, int depth = 0) {
  if (!e || depth > 16) return "...";
  switch (e->kind) {
    case ExprKind::int_lit: {
      if (e->negative || (e->type && e->type->is_signed && (int64_t)e->int_value < 0))
        return std::to_string((long long)(int64_t)e->int_value);
      return std::to_string((unsigned long long)e->int_value);
    }
    case ExprKind::float_lit: {
      char buf[64];
      snprintf(buf, sizeof buf, "%.9g", e->float_value);
      return buf;
    }
    case ExprKind::bool_lit: return e->int_value ? "true" : "false";
    case ExprKind::string_lit: return json_string(to_std(e->text));
    case ExprKind::ident: return to_std(e->text);
    case ExprKind::null_: return "null";
    case ExprKind::hole: return "?_";
    case ExprKind::field:
      return goal_expr_str(e->lhs, depth + 1) + "." + to_std(e->text);
    case ExprKind::index:
      return goal_expr_str(e->lhs, depth + 1) + "[" + goal_expr_str(e->rhs, depth + 1) + "]";
    case ExprKind::unary:
      if (e->op == Tok::bang && e->trunc) return goal_expr_str(e->lhs, depth + 1) + "!";
      return std::string(e->op == Tok::minus ? "-" : "!") + goal_expr_str(e->lhs, depth + 1);
    case ExprKind::binary:
      return goal_expr_str(e->lhs, depth + 1) + " " + goal_op_str(e->op) + " " + goal_expr_str(e->rhs, depth + 1);
    case ExprKind::cast:
      return std::string("cast(") + (e->type ? e->type->name : "?") + ") " + goal_expr_str(e->lhs, depth + 1);
    case ExprKind::call: {
      std::string s = to_std(e->text) + "(";
      for (int32_t i = 0; i < e->args.count; i++) {
        if (i) s += ", ";
        s += goal_expr_str(e->args[i], depth + 1);
      }
      return s + ")";
    }
    default:
      return e->text.count ? to_std(e->text) : std::string("expr");
  }
}

void goal_push_fact(std::vector<std::string> &facts, const std::string &f) {
  if (f.empty() || f == "true") return;
  if (std::find(facts.begin(), facts.end(), f) == facts.end()) facts.push_back(f);
}

void goal_collect_cond_facts(const Expr *c, bool truth, std::vector<std::string> &facts, int depth = 0) {
  if (!c || depth > 12 || expr_has_hole(c)) return;
  if (c->kind == ExprKind::unary && c->op == Tok::bang && !c->trunc) {
    goal_collect_cond_facts(c->lhs, !truth, facts, depth + 1);
    return;
  }
  if (c->kind == ExprKind::binary) {
    if (truth && c->op == Tok::andand) {
      goal_collect_cond_facts(c->lhs, true, facts, depth + 1);
      goal_collect_cond_facts(c->rhs, true, facts, depth + 1);
      return;
    }
    if (!truth && c->op == Tok::oror) {
      goal_collect_cond_facts(c->lhs, false, facts, depth + 1);
      goal_collect_cond_facts(c->rhs, false, facts, depth + 1);
      return;
    }
    Tok op = c->op;
    if (!truth) {
      switch (op) {
        case Tok::eqeq: op = Tok::noteq; break;
        case Tok::noteq: op = Tok::eqeq; break;
        case Tok::lt: op = Tok::ge; break;
        case Tok::le: op = Tok::gt; break;
        case Tok::gt: op = Tok::le; break;
        case Tok::ge: op = Tok::lt; break;
        default: op = Tok::eof; break;
      }
    }
    if (op != Tok::eof && (op == Tok::eqeq || op == Tok::noteq || op == Tok::lt || op == Tok::le || op == Tok::gt || op == Tok::ge)) {
      std::string ls = goal_expr_str(c->lhs), rs = goal_expr_str(c->rhs);
      if (op == Tok::ge && rs == "0") goal_push_fact(facts, "0 <= " + ls);
      else if (op == Tok::gt && ls == "0") goal_push_fact(facts, rs + " < 0");
      else goal_push_fact(facts, ls + " " + goal_op_str(op) + " " + rs);
      return;
    }
  }
  std::string raw = goal_expr_str(c);
  goal_push_fact(facts, truth ? raw : "!(" + raw + ")");
}

bool stmt_always_exits(const Stmt *s) {
  if (!s) return false;
  switch (s->kind) {
    case StmtKind::ret:
    case StmtKind::break_:
    case StmtKind::continue_:
      return true;
    case StmtKind::block:
      for (const Stmt *c : s->body)
        if (stmt_always_exits(c)) return true;
      return false;
    case StmtKind::if_:
      return s->then_ && s->else_ && stmt_always_exits(s->then_) && stmt_always_exits(s->else_);
    default:
      return false;
  }
}

std::vector<std::string> goal_proc_effects(const ProcDecl *p) {
  if (!p || !p->effect_present) return {"all"};
  if (p->pure_decl) return {"computes"};
  std::set<std::string> caps;
  for (const EffectName &n : p->effect_names) caps.insert(to_std(n.name));
  if (caps.empty()) caps.insert("computes");
  return std::vector<std::string>(caps.begin(), caps.end());
}

std::string goal_type_info_json(Type t) {
  if (!t) t = &T_INVALID;
  std::string mut = "value";
  if (t->kind == TypeKind::view) mut = t->length == 1 ? "read_only" : "mutable";
  std::string unit_json = "null", dim_json = "null", frame_json = "null";
  if (t->unit_type) {
    unit_json = json_string(t->unit_type->name);
    if (t->unit_type->struct_decl && t->unit_type->struct_decl->compatibility_metadata.count > 0) {
      std::string meta = to_std(t->unit_type->struct_decl->compatibility_metadata);
      long long m = 0, l = 0, tm = 0, a = 0, num = 1, den = 1;
      size_t qpos = meta.find(";quantity=1,");
      if (qpos != std::string::npos &&
          sscanf(meta.c_str() + qpos + 12, "%lld,%lld,%lld,%lld,%lld,%lld", &m, &l, &tm, &a, &num, &den) == 6) {
        dim_json = "{\"mass\":" + std::to_string(m) + ",\"length\":" + std::to_string(l) +
                   ",\"time\":" + std::to_string(tm) + ",\"angle\":" + std::to_string(a) +
                   ",\"numerator\":" + std::to_string(num) + ",\"denominator\":" + std::to_string(den) + "}";
      }
    }
  }
  if (t->frame_type) frame_json = json_string(t->frame_type->name);
  return "{\"name\":" + json_string(t->name) + ",\"mutability\":" + json_string(mut) +
         ",\"unit\":" + unit_json + ",\"dimensions\":" + dim_json + ",\"frame\":" + frame_json + "}";
}

struct GoalCollector {
  const Source *src = nullptr;
  std::vector<GoalRecord> goals;
  std::set<std::tuple<std::string, int32_t, int32_t>> seen_locs;

  void record_hole(Loc loc, const std::string &kind, const std::string &proc_name, Type expected,
                   const std::vector<GoalScopeVar> &vars, const std::vector<std::string> &facts,
                   const std::vector<std::string> &effects) {
    SourcePoint sp = source_point(src, loc);
    if (!seen_locs.insert({sp.path, sp.loc.line, sp.loc.col}).second) return;
    GoalRecord g;
    g.kind = kind;
    g.file = sp.path;
    g.line = sp.loc.line;
    g.col = sp.loc.col;
    g.offset = loc.offset;
    g.raw_loc = loc;
    g.enclosing_proc = proc_name;
    g.expected = expected ? expected : &T_INVALID;
    g.in_scope = vars;
    std::sort(g.in_scope.begin(), g.in_scope.end(),
              [](const GoalScopeVar &a, const GoalScopeVar &b) { return a.name < b.name; });
    for (const GoalScopeVar &v : g.in_scope) {
      if (v.is_linear && v.linear_state == "live") g.unconsumed_linear.push_back(v.name);
    }
    g.facts = facts;
    g.effects_allowed = effects;
    goals.push_back(std::move(g));
  }

  void walk_type_expr(const TypeExpr *te, Type hint_ty, const std::string &proc_name,
                      const std::vector<GoalScopeVar> &vars, const std::vector<std::string> &facts,
                      const std::vector<std::string> &effects) {
    if (!te) return;
    if (te->kind == TypeExpr::hole) {
      record_hole(te->loc, "type", proc_name, hint_ty, vars, facts, effects);
      return;
    }
    walk_type_expr(te->elem, nullptr, proc_name, vars, facts, effects);
    for (const TypeArgument &a : te->args) {
      if (a.type) walk_type_expr(a.type, nullptr, proc_name, vars, facts, effects);
    }
  }

  void mark_moved(std::vector<GoalScopeVar> &vars, const std::string &name, const char *to_state) {
    for (int i = (int)vars.size() - 1; i >= 0; --i) {
      if (vars[(size_t)i].name == name) {
        if (vars[(size_t)i].is_linear && vars[(size_t)i].linear_state == "live")
          vars[(size_t)i].linear_state = to_state;
        return;
      }
    }
  }

  void walk_expr(const Expr *e, bool value_move_ctx, bool in_defer, const std::string &proc_name,
                 std::vector<GoalScopeVar> &vars, const std::vector<std::string> &facts,
                 const std::vector<std::string> &effects) {
    if (!e) return;
    if (e->kind == ExprKind::hole) {
      record_hole(e->loc, "expression", proc_name, e->type, vars, facts, effects);
      return;
    }
    if (e->type_expr) walk_type_expr(e->type_expr, e->type, proc_name, vars, facts, effects);
    if (e->kind == ExprKind::ident && value_move_ctx && e->type && type_is_linear(e->type)) {
      mark_moved(vars, to_std(e->text), in_defer ? "deferred" : "moved");
      return;
    }
    if (e->kind == ExprKind::ifx) {
      walk_expr(e->lhs, false, in_defer, proc_name, vars, facts, effects);
      auto tf = facts, ef = facts;
      goal_collect_cond_facts(e->lhs, true, tf);
      goal_collect_cond_facts(e->lhs, false, ef);
      auto tv = vars, ev = vars;
      walk_expr(e->rhs, value_move_ctx, in_defer, proc_name, tv, tf, effects);
      walk_expr(e->third, value_move_ctx, in_defer, proc_name, ev, ef, effects);
      return;
    }
    if (e->kind == ExprKind::call) {
      for (int32_t i = 0; i < e->args.count; i++) {
        bool ref_arg = e->proc && i < e->proc->params.count && e->proc->params[i].mode == 2;
        walk_expr(e->args[i], !ref_arg, in_defer, proc_name, vars, facts, effects);
      }
      return;
    }
    walk_expr(e->lhs, e->kind == ExprKind::some || e->kind == ExprKind::sum || e->kind == ExprKind::try_,
              in_defer, proc_name, vars, facts, effects);
    walk_expr(e->rhs, e->kind == ExprKind::or_else && value_move_ctx, in_defer, proc_name, vars, facts, effects);
    walk_expr(e->third, false, in_defer, proc_name, vars, facts, effects);
    for (const Expr *a : e->args) walk_expr(a, true, in_defer, proc_name, vars, facts, effects);
    for (const FieldInit &f : e->fields) walk_expr(f.value, true, in_defer, proc_name, vars, facts, effects);
  }

  void walk_stmt(const Stmt *s, bool in_defer, const std::string &proc_name,
                 std::vector<GoalScopeVar> &vars, std::vector<std::string> &facts,
                 const std::vector<std::string> &effects) {
    if (!s) return;
    switch (s->kind) {
      case StmtKind::block: {
        const size_t v0 = vars.size(), f0 = facts.size();
        for (const Stmt *c : s->body) walk_stmt(c, in_defer, proc_name, vars, facts, effects);
        vars.resize(v0);
        facts.resize(f0);
        return;
      }
      case StmtKind::var: {
        walk_type_expr(s->type_expr, s->type, proc_name, vars, facts, effects);
        walk_expr(s->expr, true, in_defer, proc_name, vars, facts, effects);
        Type vt = s->type ? s->type : &T_INVALID;
        bool lin = type_is_linear(vt);
        std::string mut = (vt->kind == TypeKind::result) ? "immutable" : "mutable";
        vars.push_back({to_std(s->name), vt, mut, lin ? "live" : "none", lin, 0});
        return;
      }
      case StmtKind::assign:
        walk_expr(s->target, false, in_defer, proc_name, vars, facts, effects);
        walk_expr(s->expr, s->op == Tok::equal, in_defer, proc_name, vars, facts, effects);
        return;
      case StmtKind::ret:
        walk_expr(s->expr, true, in_defer, proc_name, vars, facts, effects);
        return;
      case StmtKind::expr:
        walk_expr(s->expr, true, in_defer, proc_name, vars, facts, effects);
        return;
      case StmtKind::assert_:
        walk_expr(s->expr, false, in_defer, proc_name, vars, facts, effects);
        goal_collect_cond_facts(s->expr, true, facts);
        return;
      case StmtKind::defer:
        walk_stmt(s->then_, true, proc_name, vars, facts, effects);
        return;
      case StmtKind::if_: {
        walk_expr(s->expr, false, in_defer, proc_name, vars, facts, effects);
        auto tf = facts, ef = facts;
        goal_collect_cond_facts(s->expr, true, tf);
        goal_collect_cond_facts(s->expr, false, ef);
        auto tv = vars, ev = vars;
        walk_stmt(s->then_, in_defer, proc_name, tv, tf, effects);
        if (s->else_) walk_stmt(s->else_, in_defer, proc_name, ev, ef, effects);
        const bool t_exits = stmt_always_exits(s->then_);
        const bool e_exits = s->else_ && stmt_always_exits(s->else_);
        if (t_exits && !s->else_) {
          facts = std::move(ef);
          vars = std::move(ev);
        } else if (e_exits && !t_exits) {
          facts = std::move(tf);
          vars = std::move(tv);
        } else if (!t_exits) {
          for (size_t i = 0; i < vars.size(); i++) {
            if (tv[i].linear_state == "moved" && (!s->else_ || ev[i].linear_state == "moved"))
              vars[i].linear_state = "moved";
          }
        }
        return;
      }
      case StmtKind::while_: {
        walk_expr(s->expr, false, in_defer, proc_name, vars, facts, effects);
        auto bf = facts;
        goal_collect_cond_facts(s->expr, true, bf);
        for (const ContractClause &inv : s->invariants) {
          walk_expr(inv.expr, false, in_defer, proc_name, vars, bf, effects);
          goal_collect_cond_facts(inv.expr, true, bf);
        }
        for (const Expr *d : s->decreases) walk_expr(d, false, in_defer, proc_name, vars, bf, effects);
        auto bv = vars;
        walk_stmt(s->then_, in_defer, proc_name, bv, bf, effects);
        return;
      }
      case StmtKind::for_range: {
        walk_expr(s->expr, false, in_defer, proc_name, vars, facts, effects);
        walk_expr(s->expr2, false, in_defer, proc_name, vars, facts, effects);
        auto bv = vars;
        auto bf = facts;
        std::string iv = to_std(s->name);
        bv.push_back({iv, s->type ? s->type : T_INT, "immutable", "none", false, 0});
        if (s->expr && !expr_has_hole(s->expr)) goal_push_fact(bf, goal_expr_str(s->expr) + " <= " + iv);
        if (s->expr2 && !expr_has_hole(s->expr2)) goal_push_fact(bf, iv + " < " + goal_expr_str(s->expr2));
        for (const ContractClause &inv : s->invariants) {
          walk_expr(inv.expr, false, in_defer, proc_name, bv, bf, effects);
          goal_collect_cond_facts(inv.expr, true, bf);
        }
        walk_stmt(s->then_, in_defer, proc_name, bv, bf, effects);
        return;
      }
      case StmtKind::for_each: {
        walk_expr(s->expr, false, in_defer, proc_name, vars, facts, effects);
        auto bv = vars;
        auto bf = facts;
        bv.push_back({to_std(s->name), s->type ? s->type : &T_INVALID, "immutable", "none", false, 0});
        if (s->name2.count > 0) {
          std::string idx = to_std(s->name2);
          bv.push_back({idx, T_INT, "immutable", "none", false, 0});
          if (s->expr && !expr_has_hole(s->expr)) {
            goal_push_fact(bf, "0 <= " + idx);
            goal_push_fact(bf, idx + " < " + goal_expr_str(s->expr) + ".count");
          }
        }
        for (const ContractClause &inv : s->invariants) {
          walk_expr(inv.expr, false, in_defer, proc_name, bv, bf, effects);
          goal_collect_cond_facts(inv.expr, true, bf);
        }
        walk_stmt(s->then_, in_defer, proc_name, bv, bf, effects);
        return;
      }
      case StmtKind::switch_: {
        walk_expr(s->expr, true, in_defer, proc_name, vars, facts, effects);
        std::string scr = s->expr ? goal_expr_str(s->expr) : "";
        for (const SwitchCase *arm : s->cases) {
          auto cv = vars;
          auto cf = facts;
          if (arm->enum_pattern) walk_expr(arm->enum_pattern, false, in_defer, proc_name, cv, cf, effects);
          if (arm->binding) {
            Type bt = arm->binding->type ? arm->binding->type : &T_INVALID;
            bool lin = type_is_linear(bt);
            cv.push_back({to_std(arm->binding->name), bt, "immutable", lin ? "live" : "none", lin, 0});
            if (!scr.empty()) goal_push_fact(cf, scr + " is " + to_std(arm->name) + "(" + to_std(arm->binding->name) + ")");
          } else if (!scr.empty() && arm->name.count > 0) {
            goal_push_fact(cf, scr + " == ." + to_std(arm->name));
          }
          walk_stmt(arm->body, in_defer, proc_name, cv, cf, effects);
        }
        return;
      }
      case StmtKind::lease_: {
        walk_expr(s->expr, false, in_defer, proc_name, vars, facts, effects);
        walk_expr(s->expr2, false, in_defer, proc_name, vars, facts, effects);
        auto bv = vars;
        bv.push_back({to_std(s->name), s->type ? s->type : &T_INVALID,
                      s->lease_write ? "write_lease" : "read_lease", "none", false, 0});
        walk_stmt(s->then_, in_defer, proc_name, bv, facts, effects);
        return;
      }
      case StmtKind::transaction_:
        walk_stmt(s->then_, in_defer, proc_name, vars, facts, effects);
        return;
      case StmtKind::parallel_for: {
        walk_expr(s->expr, false, in_defer, proc_name, vars, facts, effects);
        walk_expr(s->expr2, false, in_defer, proc_name, vars, facts, effects);
        walk_expr(s->target, false, in_defer, proc_name, vars, facts, effects);
        auto bv = vars;
        for (const Stmt *vs : s->body)
          if (vs) bv.push_back({to_std(vs->name), vs->type ? vs->type : &T_INVALID, "immutable", "none", false, 0});
        std::vector<std::string> pf_eff{"computes", "reads", "writes", "traps"};
        if (s->effect_present) {
          pf_eff.clear();
          pf_eff.push_back("computes");
          if (!s->pure_decl) {
            for (const EffectName &en : s->effect_names) {
              std::string nm = to_std(en.name);
              if (nm != "computes") pf_eff.push_back(nm);
            }
          }
        }
        walk_stmt(s->then_, in_defer, proc_name, bv, facts, pf_eff);
        return;
      }
      default:
        return;
    }
  }

  void walk_proc(const ProcDecl *p) {
    if (!p) return;
    std::string pname = to_std(p->name);
    auto effects = goal_proc_effects(p);
    std::vector<GoalScopeVar> vars;
    std::vector<std::string> facts;
    for (const Param &prm : p->params) {
      walk_type_expr(prm.type_expr, prm.type, pname, vars, facts, effects);
      Type pt = prm.type ? prm.type : &T_INVALID;
      bool lin_ty = type_is_linear(pt);
      bool owned_lin = lin_ty && prm.mode != 2;
      std::string mut = prm.mode == 2 ? "ref" : (prm.mode == 1 ? "consume" : "immutable");
      std::string lstate = !lin_ty ? "none" : (prm.mode == 2 ? "borrowed" : "live");
      vars.push_back({to_std(prm.name), pt, mut, lstate, owned_lin, 0});
      if (pt->kind == TypeKind::view) goal_push_fact(facts, "0 <= " + to_std(prm.name) + ".count");
    }
    walk_type_expr(p->ret_expr, p->ret, pname, vars, facts, effects);
    for (const ContractClause &cl : p->contracts) {
      if (!cl.ensures) {
        walk_expr(cl.expr, false, false, pname, vars, facts, effects);
        goal_collect_cond_facts(cl.expr, true, facts);
      } else {
        auto ev = vars;
        if (p->ret && p->ret != &T_VOID) ev.push_back({"result", p->ret, "immutable", "none", false, 0});
        walk_expr(cl.expr, false, false, pname, ev, facts, effects);
      }
    }
    for (const Expr *d : p->decreases) walk_expr(d, false, false, pname, vars, facts, effects);
    walk_stmt(p->body, false, pname, vars, facts, effects);
  }
};

}  // namespace

bool goals_admit_or_report(const Source *src, const File *file, const EmitOptions &opts,
                           bool json_mode, std::string *out_report) {
  if (!file || (!file->has_holes && !opts.goals)) return true;
  GoalCollector collector{src, {}, {}};
  std::set<const ProcDecl *> instantiated_origins;
  for (const ProcDecl *p : file->procs) {
    if (p && p->origin) instantiated_origins.insert(p->origin);
    collector.walk_proc(p);
  }
  for (const ProcDecl *gp : file->generics) {
    if (gp && !instantiated_origins.count(gp)) collector.walk_proc(gp);
  }
  for (const ConstDecl *c : file->constants) {
    if (!c) continue;
    std::vector<GoalScopeVar> empty_v;
    std::vector<std::string> empty_f, eff{"computes"};
    collector.walk_expr(c->expr, false, false, to_std(c->name), empty_v, empty_f, eff);
  }
  for (const StructDecl *sd : file->structs) {
    if (!sd) continue;
    std::vector<GoalScopeVar> sv;
    if (sd->type) sv.push_back({"self", sd->type, "immutable", "none", false, 0});
    std::vector<std::string> sf, eff{"computes", "reads", "traps"};
    for (const Field &f : sd->fields) {
      collector.walk_type_expr(f.type_expr, f.type, to_std(sd->name), sv, sf, eff);
      collector.walk_expr(f.init, false, false, to_std(sd->name), sv, sf, eff);
    }
    for (const ContractClause &inv : sd->invariants)
      collector.walk_expr(inv.expr, false, false, to_std(sd->name), sv, sf, eff);
  }
  for (const CheckDecl *ck : file->checks) {
    if (ck && ck->proc) collector.walk_proc(ck->proc);
  }
  for (const Expr *a : file->assertions) {
    std::vector<GoalScopeVar> empty_v;
    std::vector<std::string> empty_f, eff{"computes"};
    collector.walk_expr(a, false, false, "#assert", empty_v, empty_f, eff);
  }

  std::sort(collector.goals.begin(), collector.goals.end(), [](const GoalRecord &a, const GoalRecord &b) {
    if (a.file != b.file) return a.file < b.file;
    if (a.line != b.line) return a.line < b.line;
    if (a.col != b.col) return a.col < b.col;
    return a.kind < b.kind;
  });
  for (size_t i = 0; i < collector.goals.size(); i++)
    collector.goals[i].hole_id = "h" + std::to_string(i);

  if (!opts.goals) {
    if (collector.goals.empty()) return true;
    for (const GoalRecord &g : collector.goals) {
      error_at(src, g.raw_loc, "E0952",
               "unfinished typed hole '?_'",
               "inspect goal context with: coax check " + g.file + " --goals [--json]");
    }
    return false;
  }

  if (!out_report) return true;
  const std::string entry_path = !src->units.empty() ? src->units[0]->path : std::string();
  if (json_mode) {
    std::string out = "{\"schema\":\"coax.goals.v1\",\"file\":" + json_string(entry_path) +
                      ",\"hole_count\":" + std::to_string(collector.goals.size()) + ",\"holes\":[";
    for (size_t i = 0; i < collector.goals.size(); i++) {
      const GoalRecord &g = collector.goals[i];
      if (i) out += ",";
      out += "{\"hole_id\":" + json_string(g.hole_id) +
             ",\"kind\":" + json_string(g.kind) +
             ",\"file\":" + json_string(g.file) +
             ",\"line\":" + std::to_string(g.line) +
             ",\"col\":" + std::to_string(g.col) +
             ",\"enclosing_proc\":" + json_string(g.enclosing_proc) +
             ",\"expected_type\":" + json_string(g.expected ? g.expected->name : "?_") +
             ",\"type_info\":" + goal_type_info_json(g.expected) +
             ",\"in_scope\":[";
      for (size_t j = 0; j < g.in_scope.size(); j++) {
        const GoalScopeVar &v = g.in_scope[j];
        if (j) out += ",";
        out += "{\"name\":" + json_string(v.name) +
               ",\"type\":" + json_string(v.type ? v.type->name : "?_") +
               ",\"mutability\":" + json_string(v.mutability) +
               ",\"linear_state\":" + json_string(v.linear_state) + "}";
      }
      out += "],\"facts\":[";
      for (size_t j = 0; j < g.facts.size(); j++) {
        if (j) out += ",";
        out += json_string(g.facts[j]);
      }
      out += "],\"effects_allowed\":[";
      for (size_t j = 0; j < g.effects_allowed.size(); j++) {
        if (j) out += ",";
        out += json_string(g.effects_allowed[j]);
      }
      out += "],\"unconsumed_linear\":[";
      for (size_t j = 0; j < g.unconsumed_linear.size(); j++) {
        if (j) out += ",";
        out += json_string(g.unconsumed_linear[j]);
      }
      out += "]}";
    }
    out += "]}\n";
    *out_report = std::move(out);
  } else {
    std::string out;
    for (const GoalRecord &g : collector.goals) {
      out += g.file + ":" + std::to_string(g.line) + ":" + std::to_string(g.col) +
             ": goal[" + g.hole_id + "] in '" + g.enclosing_proc + "': expected " +
             (g.expected ? g.expected->name : "?_") + "\n";
      if (!g.in_scope.empty()) {
        out += "  in_scope: ";
        for (size_t j = 0; j < g.in_scope.size(); j++) {
          if (j) out += ", ";
          out += g.in_scope[j].name + ": " + (g.in_scope[j].type ? g.in_scope[j].type->name : "?_");
          if (g.in_scope[j].linear_state != "none") out += " (@linear " + g.in_scope[j].linear_state + ")";
        }
        out += "\n";
      }
      if (!g.facts.empty()) {
        out += "  facts: ";
        for (size_t j = 0; j < g.facts.size(); j++) { if (j) out += "; "; out += g.facts[j]; }
        out += "\n";
      }
      out += "  effects_allowed: ";
      for (size_t j = 0; j < g.effects_allowed.size(); j++) { if (j) out += ", "; out += g.effects_allowed[j]; }
      out += "\n";
      if (!g.unconsumed_linear.empty()) {
        out += "  unconsumed_linear: ";
        for (size_t j = 0; j < g.unconsumed_linear.size(); j++) { if (j) out += ", "; out += g.unconsumed_linear[j]; }
        out += "\n";
      }
    }
    if (collector.goals.empty()) out = entry_path + ": 0 typed holes\n";
    *out_report = std::move(out);
  }
  return true;
}

}  // namespace coax
