// Deterministic parallel_for safety (E0955, R15) & Call-DAG Lock-Level Deadlock Freedom (E0956-E0957, #31).
#ifndef COAX_CONCURRENCY_INCLUDED_
#define COAX_CONCURRENCY_INCLUDED_

namespace coax {
namespace concurrency_detail {

// Allowed effect bits for parallel_for workers: computes (0), traps (4), reads (8), writes (16).
// Disallowed: io (1), foreign (2), unsafe (32), clock (64), suspends (128), allocates (256).
static uint32_t pf_effect_bit(const char *nm) {
  const int64_t b = EC_name({nm, (int64_t)strlen(nm)});
  return b > 0 ? (uint32_t)b : 0u;
}

static uint32_t pf_allowed_mask() {
  return pf_effect_bit("traps") | pf_effect_bit("reads") | pf_effect_bit("writes");
}

static std::string format_effect_bits(uint32_t mask) {
  std::string out;
  const char *names[] = {"io", "foreign", "traps", "reads", "writes", "unsafe", "clock", "suspends", "allocates"};
  for (const char *nm : names) {
    uint32_t bit = pf_effect_bit(nm);
    if (bit && (mask & bit)) {
      if (!out.empty()) out += ", ";
      out += nm;
    }
  }
  return out.empty() ? std::string("disallowed effect") : out;
}

static bool type_has_writable_view(Type t, std::unordered_set<Type> &seen) {
  if (!t || !seen.insert(t).second) return false;
  if (t->kind == TypeKind::view) return t->length == 0;  // length == 0 is writable []T; length == 1 is [] const T
  if (t->kind == TypeKind::array) return type_has_writable_view(t->elem, seen);
  if (t->kind == TypeKind::optional) return type_has_writable_view(t->elem, seen);
  if (t->kind == TypeKind::result)
    return type_has_writable_view(t->elem, seen) || type_has_writable_view(t->sum_error, seen);
  if (t->kind == TypeKind::struct_ && t->struct_decl) {
    for (const Field &f : t->struct_decl->fields)
      if (type_has_writable_view(f.type, seen)) return true;
  }
  if (t->kind == TypeKind::union_ && t->union_decl) {
    for (const UnionVariant &v : t->union_decl->variants)
      if (type_has_writable_view(v.type, seen)) return true;
  }
  return false;
}

static std::string expr_root_local_ident(const Expr *e) {
  const Expr *cur = e;
  while (cur && (cur->kind == ExprKind::slice || cur->kind == ExprKind::index || cur->kind == ExprKind::field)) {
    cur = cur->lhs;
  }
  if (cur && cur->kind == ExprKind::ident && !cur->constant) return to_std(cur->text);
  return "";
}

static bool extract_mutex_guard_level(Type t, int64_t *level_out) {
  if (!t || t->kind != TypeKind::struct_ || !t->struct_decl || !t->struct_decl->linear) return false;
  const StructDecl *sd = t->struct_decl;
  const std::string base = sd->origin ? to_std(sd->origin->name) : to_std(sd->name);
  if (base != "MutexGuard") return false;
  for (const Field &f : sd->fields) {
    if (to_std(f.name) == "level_tag" && f.type && f.type->kind == TypeKind::array) {
      if (level_out) *level_out = f.type->length;
      return true;
    }
  }
  return false;
}

static bool type_contains_mutex_guard(Type t, std::unordered_set<Type> &seen) {
  if (!t || !seen.insert(t).second) return false;
  if (extract_mutex_guard_level(t, nullptr)) return true;
  if (t->kind == TypeKind::array || t->kind == TypeKind::optional || t->kind == TypeKind::view)
    return type_contains_mutex_guard(t->elem, seen);
  if (t->kind == TypeKind::result)
    return type_contains_mutex_guard(t->elem, seen) || type_contains_mutex_guard(t->sum_error, seen);
  if (t->kind == TypeKind::struct_ && t->struct_decl) {
    for (const Field &f : t->struct_decl->fields)
      if (type_contains_mutex_guard(f.type, seen)) return true;
  }
  if (t->kind == TypeKind::union_ && t->union_decl) {
    for (const UnionVariant &v : t->union_decl->variants)
      if (type_contains_mutex_guard(v.type, seen)) return true;
  }
  return false;
}

static bool is_mutex_module_proc(const File *file, const ProcDecl *p) {
  if (!file || !p) return false;
  const ProcDecl *orig = p->origin ? p->origin : p;
  const SourceUnit *u = source_unit_at(file->src, orig->loc);
  return u && u->module == "coax.sync.mutex";
}

static bool is_blocking_lock_primitive(const File *file, const ProcDecl *p, int64_t *level_out) {
  if (!p || !is_mutex_module_proc(file, p)) return false;
  const std::string nm = to_std(p->name);
  if (nm != "lock") return false;
  return extract_mutex_guard_level(p->ret, level_out);
}

static bool is_unlock_primitive(const File *file, const ProcDecl *p) {
  if (!p || !is_mutex_module_proc(file, p)) return false;
  return to_std(p->name) == "unlock";
}

struct HeldLockInterval {
  std::string guard;
  int64_t level = 0;
  int32_t begin_line = 0;
  int32_t end_line = 0;
};

struct LockGraphSummary {
  std::unordered_map<const ProcDecl *, int64_t> min_level;              // present iff proc directly/transitively calls blocking lock
  std::unordered_map<const ProcDecl *, std::vector<std::string>> min_witness; // proc -> ... -> lock(Mutex(..., L))
  std::unordered_map<const ProcDecl *, uint32_t> proc_effects;          // transitive EC effect bitmask per proc
  std::unordered_map<const ProcDecl *, std::string> io_or_susp_witness; // witness path to io or suspends
  std::unordered_map<const ProcDecl *, std::vector<HeldLockInterval>> intervals;
};

static uint32_t direct_stmt_effects(const File *file, const Stmt *root, bool wrapping,
                                    std::vector<std::pair<const ProcDecl *, Loc>> *callees_out) {
  uint32_t bits = 0;
  const uint32_t b_io = pf_effect_bit("io");
  const uint32_t b_traps = pf_effect_bit("traps");
  const uint32_t b_reads = pf_effect_bit("reads");
  const uint32_t b_writes = pf_effect_bit("writes");
  const uint32_t b_unsafe = pf_effect_bit("unsafe");
  std::function<void(const Expr *, bool)> we = [&](const Expr *e, bool place) {
    if (!e) return;
    if (e->kind == ExprKind::ct_value) return;
    if (e->own_effects & 2) bits |= b_traps;
    if (!wrapping && (e->own_effects & 4)) bits |= b_traps;
    if (e->kind == ExprKind::call) {
      if (e->builtin_print) bits |= b_io;
      if (e->byte_intrinsic == ByteIntrinsic::secure_zero) bits |= b_writes;
      if (e->byte_intrinsic == ByteIntrinsic::bytes_overlap) bits |= b_unsafe;
      if (e->proc && callees_out) callees_out->push_back({e->proc, e->loc});
    }
    if (e->kind == ExprKind::index && !place && e->lhs && e->lhs->type &&
        (e->lhs->type->kind == TypeKind::view || e->lhs->type->kind == TypeKind::string_)) {
      bits |= b_reads;
    }
    we(e->lhs, place && (e->kind == ExprKind::index || e->kind == ExprKind::field));
    we(e->rhs, false);
    we(e->third, false);
    for (const Expr *a : e->args) we(a, false);
    for (const FieldInit &f : e->fields) we(f.value, false);
  };
  std::function<void(const Stmt *)> ws = [&](const Stmt *s) {
    if (!s) return;
    if (s->kind == StmtKind::assert_) bits |= b_traps;
    if (s->own_effects & 2) bits |= b_traps;
    if (!wrapping && (s->own_effects & 4)) bits |= b_traps;
    if (s->kind == StmtKind::var && s->uninit) bits |= b_unsafe;
    if (s->kind == StmtKind::lease_) bits |= b_unsafe;
    if (s->kind == StmtKind::transaction_) bits |= (b_reads | b_traps);
    if (s->kind == StmtKind::for_each && s->expr && s->expr->type &&
        (s->expr->type->kind == TypeKind::view || s->expr->type->kind == TypeKind::string_)) {
      bits |= b_reads;
    }
    if (s->kind == StmtKind::assign) {
      const Expr *cur = s->target;
      while (cur && (cur->kind == ExprKind::field || cur->kind == ExprKind::index)) {
        if (cur->kind == ExprKind::index && cur->lhs && cur->lhs->type && cur->lhs->type->kind == TypeKind::view) {
          bits |= b_writes;
          break;
        }
        cur = cur->lhs;
      }
      we(s->target, s->op == Tok::equal);
      we(s->expr, false);
      return;
    }
    we(s->expr, false);
    we(s->expr2, false);
    we(s->target, false);
    for (const Expr *d : s->decreases) we(d, false);
    for (const Stmt *ch : s->body) ws(ch);
    ws(s->then_);
    ws(s->else_);
    for (const SwitchCase *arm : s->cases) {
      we(arm->enum_pattern, false);
      ws(arm->body);
    }
  };
  (void)file;
  ws(root);
  return bits;
}

static void build_lock_graph_summary(const File *file, const EmitOptions &opts, LockGraphSummary *out) {
  std::vector<const ProcDecl *> procs;
  std::unordered_set<const ProcDecl *> seen_p;
  for (const ProcDecl *p : file->procs)
    if (p && seen_p.insert(p).second) procs.push_back(p);
  for (const CheckDecl *c : file->checks)
    if (c && c->proc && seen_p.insert(c->proc).second) procs.push_back(c->proc);

  const uint32_t b_foreign = pf_effect_bit("foreign");
  const uint32_t b_io = pf_effect_bit("io");
  const uint32_t b_susp = pf_effect_bit("suspends");

  std::unordered_map<const ProcDecl *, std::vector<const ProcDecl *>> adj;
  for (const ProcDecl *p : procs) {
    uint32_t own = 0;
    if (p->foreign) {
      if (p->effect_present) {
        for (const EffectName &en : p->effect_names) {
          int64_t eb = EC_name({en.name.data, en.name.count});
          if (eb > 0) own |= (uint32_t)eb;
        }
      } else {
        own |= b_foreign;
      }
      if (!p->bpf_helper) own |= b_foreign;
    } else if (p->body) {
      std::vector<std::pair<const ProcDecl *, Loc>> cs;
      own = direct_stmt_effects(file, p->body, opts.wrapping, &cs);
      auto &vec = adj[p];
      for (const auto &[q, loc] : cs) {
        (void)loc;
        vec.push_back(q);
      }
    }
    out->proc_effects[p] = own;
    if (own & (b_io | b_susp)) out->io_or_susp_witness[p] = to_std(p->name);

    int64_t direct_lv = 0;
    if (is_blocking_lock_primitive(file, p, &direct_lv)) {
      out->min_level[p] = direct_lv;
      out->min_witness[p] = {"lock(" + (p->params.count > 0 && p->params[0].type ? p->params[0].type->name : "Mutex") + ")"};
    }
  }

  // Fixed-point propagation over concrete call graph for transitive effects and min_acquired_level(P).
  bool changed = true;
  while (changed) {
    changed = false;
    for (const ProcDecl *p : procs) {
      auto it = adj.find(p);
      if (it == adj.end()) continue;
      for (const ProcDecl *q : it->second) {
        uint32_t qe = out->proc_effects[q];
        if ((out->proc_effects[p] | qe) != out->proc_effects[p]) {
          out->proc_effects[p] |= qe;
          changed = true;
        }
        if (!out->io_or_susp_witness.count(p) && out->io_or_susp_witness.count(q)) {
          out->io_or_susp_witness[p] = to_std(p->name) + " -> " + out->io_or_susp_witness[q];
          changed = true;
        }
        // try_lock is non-blocking: do not propagate blocking lock acquisition through try_lock!
        if (is_mutex_module_proc(file, q) && to_std(q->name) == "try_lock") continue;
        auto mit = out->min_level.find(q);
        if (mit != out->min_level.end()) {
          int64_t cand = mit->second;
          auto cur = out->min_level.find(p);
          if (cur == out->min_level.end() || cand < cur->second) {
            out->min_level[p] = cand;
            std::vector<std::string> w;
            if (!is_blocking_lock_primitive(file, p, nullptr)) w.push_back(to_std(p->name));
            const auto &qw = out->min_witness[q];
            w.insert(w.end(), qw.begin(), qw.end());
            out->min_witness[p] = std::move(w);
            changed = true;
          }
        }
      }
    }
  }
}

static bool check_parallel_for_proc(const File *file, const ProcDecl *proc, const EmitOptions &opts,
                                    const LockGraphSummary &summary) {
  if (!proc || proc->foreign || !proc->body) return true;
  bool ok = true;
  const uint32_t max_allowed = pf_allowed_mask();

  std::function<void(const Stmt *)> walk = [&](const Stmt *s) {
    if (!s) return;
    if (s->kind == StmtKind::parallel_for) {
      if (opts.bpf || opts.cuda || opts.metal_compute || opts.quantity_device) {
        error_at(file->src, s->loc, "E0955",
                 "parallel_for is a host CPU disjoint-slice primitive and is not supported on device or eBPF targets");
        ok = false;
        return;
      }
      uint32_t worker_allowed = max_allowed;
      if (s->effect_present) {
        worker_allowed = 0;
        if (!s->pure_decl) {
          for (const EffectName &en : s->effect_names) {
            int64_t eb = EC_name({en.name.data, en.name.count});
            if (eb < 0) {
              error_at(file->src, en.loc, "E0940", "unknown effect capability '" + to_std(en.name) + "'");
              ok = false;
            } else {
              worker_allowed |= (uint32_t)eb;
            }
          }
        }
        const uint32_t illegal_decl = worker_allowed & ~max_allowed;
        if (illegal_decl != 0) {
          error_at(file->src, s->effect_loc.line ? s->effect_loc : s->loc, "E0955",
                   "parallel_for worker declares disallowed effect(s) " + format_effect_bits(illegal_decl) +
                       " (must stay within #effects(computes, reads, writes, traps))");
          ok = false;
        }
      }

      // Check body + transitive callee effects against worker_allowed & max_allowed.
      std::vector<std::pair<const ProcDecl *, Loc>> callees;
      const uint32_t direct_eff = direct_stmt_effects(file, s->then_, opts.wrapping, &callees);
      const uint32_t eff_cap = worker_allowed & max_allowed;
      if (direct_eff & ~eff_cap) {
        error_at(file->src, s->loc, "E0955",
                 "parallel_for worker in '" + to_std(proc->name) + "' performs disallowed effect(s): " +
                     format_effect_bits(direct_eff & ~eff_cap));
        ok = false;
      }
      for (const auto &[q, cloc] : callees) {
        auto it = summary.proc_effects.find(q);
        const uint32_t qeff = it == summary.proc_effects.end() ? 0u : it->second;
        if (qeff & ~eff_cap) {
          error_at(file->src, cloc, "E0955",
                   "parallel_for worker in '" + to_std(proc->name) + "' calls '" + to_std(q->name) +
                       "' reaching disallowed effect(s): " + format_effect_bits(qeff & ~eff_cap),
                   "parallel_for workers may only compute, read, write disjoint chunk views, and trap");
          ok = false;
        }
      }

      // Collect inner local declarations to distinguish inner locals from captured outer bindings.
      std::unordered_set<std::string> inner_locals;
      for (const Stmt *vs : s->body)
        if (vs && vs->name.count) inner_locals.insert(to_std(vs->name));
      std::function<void(const Stmt *)> collect_decls = [&](const Stmt *st) {
        if (!st) return;
        if (st->kind == StmtKind::var || st->kind == StmtKind::for_range || st->kind == StmtKind::for_each || st->kind == StmtKind::lease_) {
          if (st->name.count) inner_locals.insert(to_std(st->name));
          if (st->name2.count) inner_locals.insert(to_std(st->name2));
        }
        if (st->kind == StmtKind::parallel_for) {
          for (const Stmt *vs : st->body)
            if (vs && vs->name.count) inner_locals.insert(to_std(vs->name));
        }
        for (const Stmt *ch : st->body) collect_decls(ch);
        collect_decls(st->then_);
        collect_decls(st->else_);
        for (const SwitchCase *arm : st->cases) {
          if (arm->binding && arm->binding->name.count) inner_locals.insert(to_std(arm->binding->name));
          collect_decls(arm->body);
        }
      };
      collect_decls(s->then_);

      const std::string out_root = expr_root_local_ident(s->target);
      const std::string chunk_param = s->body.count >= 2 ? to_std(s->body[1]->name) : std::string("tile_out");
      std::unordered_set<std::string> reported_caps;

      std::function<void(const Expr *)> check_e = [&](const Expr *e) {
        if (!e) return;
        if (e->kind == ExprKind::ident && !e->constant) {
          std::string nm = to_std(e->text);
          if (!inner_locals.count(nm)) {
            if (!out_root.empty() && nm == out_root && reported_caps.insert("alias:" + nm).second) {
              error_at(file->src, e->loc, "E0955",
                       "parallel_for worker accesses partitioned output '" + nm +
                           "' directly; read and write through disjoint chunk parameter '" + chunk_param + "'");
              ok = false;
            } else {
              std::unordered_set<Type> seen_t;
              if (type_has_writable_view(e->type, seen_t) && reported_caps.insert("mut:" + nm).second) {
                error_at(file->src, e->loc, "E0955",
                         "parallel_for worker captures writable shared state '" + nm + "' (" +
                             (e->type ? e->type->name : "[]T") + ")",
                         "pass shared inputs as read-only '[] const T' views or owned Copy values");
                ok = false;
              }
            }
          }
        }
        check_e(e->lhs);
        check_e(e->rhs);
        check_e(e->third);
        for (const Expr *a : e->args) check_e(a);
        for (const FieldInit &f : e->fields) check_e(f.value);
      };
      std::function<void(const Stmt *)> check_s = [&](const Stmt *st) {
        if (!st) return;
        if (st->kind == StmtKind::ret) {
          error_at(file->src, st->loc, "E0955",
                   "parallel_for worker cannot 'return' from enclosing procedure '" + to_std(proc->name) + "'");
          ok = false;
        }
        if (st->kind == StmtKind::assign) {
          std::string root = expr_root_local_ident(st->target);
          if (!root.empty() && !inner_locals.count(root) && reported_caps.insert("write:" + root).second) {
            error_at(file->src, st->loc, "E0955",
                     "parallel_for worker mutates outer variable '" + root + "'",
                     "write only to local worker variables or elements of disjoint chunk parameter '" + chunk_param + "'");
            ok = false;
          }
        }
        check_e(st->expr);
        check_e(st->expr2);
        check_e(st->target);
        for (const Expr *d : st->decreases) check_e(d);
        for (const Stmt *ch : st->body) check_s(ch);
        check_s(st->then_);
        check_s(st->else_);
        for (const SwitchCase *arm : st->cases) {
          check_e(arm->enum_pattern);
          check_s(arm->body);
        }
      };
      check_s(s->then_);
    }
    for (const Stmt *ch : s->body) walk(ch);
    walk(s->then_);
    walk(s->else_);
    for (const SwitchCase *arm : s->cases) walk(arm->body);
  };
  walk(proc->body);
  return ok;
}

static bool check_locks_and_guards_proc(const File *file, const ProcDecl *proc,
                                        LockGraphSummary *summary, bool emit_diags) {
  if (!proc || proc->foreign) return true;
  bool ok = true;
  const std::string pname = to_std(proc->name);

  if (!is_mutex_module_proc(file, proc) && proc->ret && proc->ret != &T_VOID) {
    std::unordered_set<Type> seen_ret;
    if (type_contains_mutex_guard(proc->ret, seen_ret)) {
      if (emit_diags) {
        error_at(file->src, proc->ret_expr ? proc->ret_expr->loc : proc->loc, "E0957",
                 "procedure '" + pname + "' returns MutexGuard type '" + proc->ret->name +
                     "' across return boundary; guards must stay lexically scoped to their critical section",
                 "consume the MutexGuard with unlock or 'defer unlock(m, guard)' before returning");
      }
      ok = false;
    }
  }
  if (!proc->body) return ok;

  struct LiveGuard {
    std::string name;
    int64_t level = 0;
    int32_t begin_line = 0;
    int scope_depth = 0;
    int defer_scope_depth = -1;
  };

  const uint32_t b_io = pf_effect_bit("io");
  const uint32_t b_susp = pf_effect_bit("suspends");

  std::vector<LiveGuard> held;
  for (const Param &prm : proc->params) {
    int64_t lv = 0;
    if (extract_mutex_guard_level(prm.type, &lv)) {
      const int32_t ln = source_point(file->src, prm.loc).loc.line;
      held.push_back({to_std(prm.name), lv, ln, 0, prm.mode == 2 ? 0 : -1});
    }
  }

  auto highest_held = [&](const std::vector<LiveGuard> &st) -> const LiveGuard * {
    const LiveGuard *best = nullptr;
    for (const LiveGuard &g : st)
      if (!best || g.level > best->level) best = &g;
    return best;
  };

  auto push_interval = [&](const LiveGuard &g, Loc end_loc) {
    int32_t eln = source_point(file->src, end_loc).loc.line;
    if (eln < g.begin_line) eln = g.begin_line;
    summary->intervals[proc].push_back({g.name, g.level, g.begin_line, eln});
  };

  std::function<void(const Expr *, std::vector<LiveGuard> &, int, bool)> walk_e =
      [&](const Expr *e, std::vector<LiveGuard> &st, int depth, bool in_defer) {
        if (!e) return;
        for (const Expr *a : e->args) walk_e(a, st, depth, in_defer);
        walk_e(e->lhs, st, depth, in_defer);
        walk_e(e->rhs, st, depth, in_defer);
        walk_e(e->third, st, depth, in_defer);
        for (const FieldInit &f : e->fields) walk_e(f.value, st, depth, in_defer);

        if (e->kind != ExprKind::call) return;

        // 1. Check E0957 (io / suspends while guard is held) and E0956 (L_next <= L_held).
        if (!st.empty() && !in_defer) {
          const LiveGuard *hg = highest_held(st);
          if (e->builtin_print) {
            if (emit_diags) {
              error_at(file->src, e->loc, "E0957",
                       "MutexGuard '" + hg->name + "' (level " + std::to_string(hg->level) +
                           ") held across blocking 'io' ('print') in '" + pname + "'",
                       "unlock the MutexGuard before performing I/O");
            }
            ok = false;
          } else if (e->proc) {
            auto eit = summary->proc_effects.find(e->proc);
            const uint32_t qeff = eit == summary->proc_effects.end() ? 0u : eit->second;
            if (qeff & (b_io | b_susp)) {
              const std::string what = (qeff & b_susp) ? "'suspends'" : "blocking 'io'";
              auto wit = summary->io_or_susp_witness.find(e->proc);
              const std::string chain = pname + " -> " + (wit != summary->io_or_susp_witness.end() ? wit->second : to_std(e->proc->name));
              if (emit_diags) {
                error_at(file->src, e->loc, "E0957",
                         "MutexGuard '" + hg->name + "' (level " + std::to_string(hg->level) + ") held across " +
                             what + "; call path: " + chain,
                         "release the MutexGuard before calling procedures that perform I/O or suspend");
              }
              ok = false;
            }
            const bool is_try = is_mutex_module_proc(file, e->proc) && to_std(e->proc->name) == "try_lock";
            // Skip internal lock(m) inside coax.sync.mutex::lock_after ONLY when lock_after satisfied L_next > L_held;
            // if L_next <= L_held inside lock_after, report at caller (or on standalone lock_after)!
            const bool skip_internal_lock_after = is_mutex_module_proc(file, proc) && pname == "lock_after";
            if (!is_try && !skip_internal_lock_after) {
              auto mit = summary->min_level.find(e->proc);
              if (mit != summary->min_level.end()) {
                const int64_t next_lv = mit->second;
                if (next_lv <= hg->level) {
                  std::string chain = pname;
                  for (const std::string &step : summary->min_witness[e->proc]) chain += " -> " + step;
                  const std::string kind = (next_lv == hg->level) ? "re-entrant self-deadlock" : "lock-order inversion";
                  if (emit_diags) {
                    error_at(file->src, e->loc, "E0956",
                             kind + " in '" + pname + "': holds MutexGuard '" + hg->name + "' at level " +
                                 std::to_string(hg->level) + " while acquiring level " + std::to_string(next_lv) +
                                 " (L_next <= L_held); witness call chain: " + chain,
                             "acquire Mutex locks in strictly ascending $Level order (L_next > L_held)");
                  }
                  ok = false;
                }
              }
            }
          }
        }

        // 2. Update held guard state on consume/unlock or defer unlock.
        if (e->proc) {
          for (int32_t i = 0; i < e->proc->params.count && i < e->args.count; i++) {
            const Param &prm = e->proc->params[i];
            int64_t glv = 0;
            if (prm.mode == 2 || !extract_mutex_guard_level(prm.type, &glv)) continue;
            const std::string arg_nm = expr_root_local_ident(e->args[i]);
            if (arg_nm.empty()) continue;
            for (auto it = st.begin(); it != st.end(); ++it) {
              if (it->name == arg_nm) {
                if (in_defer && is_unlock_primitive(file, e->proc)) {
                  it->defer_scope_depth = depth;
                } else if (!in_defer) {
                  push_interval(*it, e->loc);
                  st.erase(it);
                }
                break;
              }
            }
          }
        }
      };

  std::function<void(const Stmt *, std::vector<LiveGuard> &, int)> walk_s =
      [&](const Stmt *s, std::vector<LiveGuard> &st, int depth) {
        if (!s) return;
        switch (s->kind) {
          case StmtKind::block: {
            const int inner_d = depth + 1;
            for (const Stmt *ch : s->body) walk_s(ch, st, inner_d);
            Loc end_loc = s->body.count > 0 ? s->body[s->body.count - 1]->loc : s->loc;
            for (auto it = st.begin(); it != st.end();) {
              if (it->scope_depth >= inner_d || it->defer_scope_depth == inner_d) {
                push_interval(*it, end_loc);
                it = st.erase(it);
              } else {
                ++it;
              }
            }
            return;
          }
          case StmtKind::defer:
            walk_e(s->then_ && s->then_->kind == StmtKind::expr ? s->then_->expr : nullptr, st, depth, true);
            if (s->then_ && s->then_->kind == StmtKind::block) {
              for (const Stmt *ch : s->then_->body)
                if (ch && ch->kind == StmtKind::expr) walk_e(ch->expr, st, depth, true);
            }
            return;
          case StmtKind::var: {
            walk_e(s->expr, st, depth, false);
            int64_t lv = 0;
            if (extract_mutex_guard_level(s->type, &lv)) {
              const int32_t ln = source_point(file->src, s->loc).loc.line;
              st.push_back({to_std(s->name), lv, ln, depth, -1});
            }
            return;
          }
          case StmtKind::while_: {
            walk_e(s->expr, st, depth, false);
            if (s->decreases.count == 0 && !st.empty()) {
              const LiveGuard *hg = highest_held(st);
              if (emit_diags) {
                error_at(file->src, s->loc, "E0957",
                         "MutexGuard '" + hg->name + "' (level " + std::to_string(hg->level) +
                             ") held across unbounded 'while' loop without #decreases in '" + pname + "'",
                         "unlock the MutexGuard before the loop or prove bounded termination with #decreases(...)");
              }
              ok = false;
            }
            for (const Expr *d : s->decreases) walk_e(d, st, depth, false);
            auto inner_st = st;
            walk_s(s->then_, inner_st, depth + 1);
            return;
          }
          case StmtKind::ret: {
            walk_e(s->expr, st, depth, false);
            if (!is_mutex_module_proc(file, proc)) {
              for (const LiveGuard &g : st) {
                if (g.defer_scope_depth < 0) {
                  if (emit_diags) {
                    error_at(file->src, s->loc, "E0957",
                             "MutexGuard '" + g.name + "' (level " + std::to_string(g.level) +
                                 ") held across return boundary in '" + pname + "'",
                             "unlock the MutexGuard or register 'defer unlock(m, " + g.name + ")' before returning");
                  }
                  ok = false;
                  break;
                }
              }
            }
            st.clear();
            return;
          }
          case StmtKind::if_: {
            walk_e(s->expr, st, depth, false);
            auto then_st = st;
            auto else_st = st;
            walk_s(s->then_, then_st, depth + 1);
            if (s->else_) walk_s(s->else_, else_st, depth + 1);
            // Keep conservative union of still-held guards across branches.
            std::vector<LiveGuard> merged = then_st;
            for (const LiveGuard &eg : else_st) {
              bool found = false;
              for (const LiveGuard &mg : merged)
                if (mg.name == eg.name) { found = true; break; }
              if (!found) merged.push_back(eg);
            }
            st = std::move(merged);
            return;
          }
          case StmtKind::switch_: {
            walk_e(s->expr, st, depth, false);
            std::vector<LiveGuard> merged;
            for (const SwitchCase *arm : s->cases) {
              auto arm_st = st;
              walk_e(arm->enum_pattern, arm_st, depth + 1, false);
              if (arm->binding) {
                int64_t lv = 0;
                if (extract_mutex_guard_level(arm->binding->type, &lv)) {
                  const int32_t ln = source_point(file->src, arm->binding->loc).loc.line;
                  arm_st.push_back({to_std(arm->binding->name), lv, ln, depth + 1, -1});
                }
              }
              walk_s(arm->body, arm_st, depth + 1);
              for (auto it = arm_st.begin(); it != arm_st.end();) {
                if (it->scope_depth >= depth + 1 || it->defer_scope_depth == depth + 1) {
                  push_interval(*it, arm->loc);
                  it = arm_st.erase(it);
                } else {
                  ++it;
                }
              }
              for (const LiveGuard &ag : arm_st) {
                bool found = false;
                for (const LiveGuard &mg : merged)
                  if (mg.name == ag.name) { found = true; break; }
                if (!found) merged.push_back(ag);
              }
            }
            if (s->cases.count > 0) st = std::move(merged);
            return;
          }
          default: {
            walk_e(s->target, st, depth, false);
            walk_e(s->expr, st, depth, false);
            walk_e(s->expr2, st, depth, false);
            for (const Expr *d : s->decreases) walk_e(d, st, depth, false);
            auto inner_st = st;
            for (const Stmt *ch : s->body) walk_s(ch, inner_st, depth + 1);
            walk_s(s->then_, inner_st, depth + 1);
            walk_s(s->else_, inner_st, depth + 1);
            return;
          }
        }
      };

  walk_s(proc->body, held, 0);
  return ok;
}

static bool concurrency_admit(const File *file, const EmitOptions &opts, LockGraphSummary *summary_out = nullptr) {
  LockGraphSummary local_summary;
  LockGraphSummary *sum = summary_out ? summary_out : &local_summary;
  build_lock_graph_summary(file, opts, sum);

  bool ok = true;
  std::unordered_set<const ProcDecl *> checked;
  for (const ProcDecl *p : file->procs) {
    if (!p || !checked.insert(p).second) continue;
    if (!check_parallel_for_proc(file, p, opts, *sum)) ok = false;
    if (!check_locks_and_guards_proc(file, p, sum, true)) ok = false;
  }
  for (const CheckDecl *c : file->checks) {
    if (!c || !c->proc || !checked.insert(c->proc).second) continue;
    if (!check_parallel_for_proc(file, c->proc, opts, *sum)) ok = false;
    if (!check_locks_and_guards_proc(file, c->proc, sum, true)) ok = false;
  }
  return ok;
}

}  // namespace concurrency_detail
}  // namespace coax

#endif  // COAX_CONCURRENCY_INCLUDED_
