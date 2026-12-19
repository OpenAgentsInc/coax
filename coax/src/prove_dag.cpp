// Prover IR DAG builder, hash-consing, constant folding, McCarthy sum reduction,
// and per-obligation cone-of-influence extractor for `coax/src/prove.cpp`.

namespace coax::prove_detail {

#ifndef COAX_BOOTSTRAP_IMPORTER

enum PvOp : uint32_t {
  PV_NOP = 0, PV_CONST = 1, PV_VAR = 2, PV_ARR_VAR = 3,
  PV_NOT = 4, PV_AND = 5, PV_OR = 6, PV_XOR = 7, PV_IMP = 8, PV_IFF = 9, PV_ITE = 10,
  PV_BV_NOT = 11, PV_BV_NEG = 12, PV_BV_ADD = 13, PV_BV_SUB = 14, PV_BV_MUL = 15,
  PV_BV_UDIV = 16, PV_BV_SDIV = 17, PV_BV_UREM = 18, PV_BV_SREM = 19,
  PV_BV_AND = 20, PV_BV_OR = 21, PV_BV_XOR = 22, PV_BV_SHL = 23, PV_BV_LSHR = 24, PV_BV_ASHR = 25,
  PV_BV_ZEXT = 26, PV_BV_SEXT = 27, PV_BV_TRUNC = 28,
  PV_EQ = 29, PV_NE = 30, PV_ULT = 31, PV_ULE = 32, PV_SLT = 33, PV_SLE = 34,
  PV_ADD_OVF_S = 35, PV_ADD_OVF_U = 36, PV_SUB_OVF_S = 37, PV_SUB_OVF_U = 38,
  PV_NEG_OVF_S = 39, PV_MUL_OVF_S = 40, PV_MUL_OVF_U = 41,
  PV_SELECT = 42, PV_STORE = 43, PV_UF_APP = 44,
};

constexpr uint32_t PV_ST_UNSAT = 0;
constexpr uint32_t PV_ST_SAT = 1;
constexpr uint32_t PV_ST_BUDGET = 2;
constexpr uint32_t PV_ST_INVALID = 3;

constexpr int32_t DAG_MAX_CONE_NODES = 512;
constexpr int32_t DAG_MAX_CONE_VARS = 256;
constexpr int32_t DAG_MAX_CONE_READS = 128;

static inline uint64_t bv_mask(uint32_t w) {
  return w >= 64 ? ~uint64_t(0) : ((uint64_t(1) << w) - 1u);
}

static inline int64_t bv_sext_s64(uint64_t bits, uint32_t w) {
  uint64_t m = bv_mask(w);
  uint64_t xm = bits & m;
  if (w < 64 && ((xm >> (w - 1)) & 1u)) xm |= (~m);
  return static_cast<int64_t>(xm);
}

struct SymVal {
  enum Kind : uint8_t { Invalid, Void, Scalar, Struct, Optional, Result, View } kind = Invalid;
  Type type = nullptr;
  int32_t node = -1;            // Scalar: BV/bool node; Optional: has_val; Result: is_ok
  uint32_t width = 64;
  bool is_signed = false;
  std::vector<SymVal> fields;   // Struct: fields; Optional: [0]=val; Result: [0]=ok, [1]=err
  // View / fixed array (SoA over flattened leaf scalar columns):
  std::vector<int32_t> arr_nodes;
  std::vector<int32_t> base_aids;
  int32_t offset_node = -1;
  int32_t count_node = -1;
  bool is_fixed_array = false;
};

struct ConeMapping {
  std::vector<coax_t_PV_Node> nodes;
  int32_t root = -1;
  std::vector<int32_t> sub_vid_to_global;
  std::vector<int32_t> sub_aid_to_global;
  bool overflow = false;
};

struct IrDag {
  std::vector<coax_t_PV_Node> nodes;
  std::vector<ProveVarMeta> vars;
  std::vector<ProveArrMeta> arrs;
  std::unordered_map<uint64_t, std::vector<int32_t>> memo;
  int32_t n_false = -1;
  int32_t n_true = -1;

  IrDag() {
    n_false = emit_raw({PV_CONST, 1, 0, -1, -1, -1, 0});
    n_true = emit_raw({PV_CONST, 1, 0, -1, -1, -1, 1});
  }

  static uint64_t hash_node(const coax_t_PV_Node &n) {
    uint64_t h = 1469598103934665603ULL;
    auto mix = [&](uint64_t x) { h ^= x; h *= 1099511628211ULL; };
    mix(n.op); mix(n.width); mix(n.flags);
    mix((uint64_t)n.a); mix((uint64_t)n.b); mix((uint64_t)n.c); mix(n.imm);
    return h;
  }

  int32_t emit_raw(const coax_t_PV_Node &nd) {
    uint64_t h = hash_node(nd);
    auto &bucket = memo[h];
    for (int32_t idx : bucket) {
      const auto &o = nodes[(size_t)idx];
      if (o.op == nd.op && o.width == nd.width && o.flags == nd.flags &&
          o.a == nd.a && o.b == nd.b && o.c == nd.c && o.imm == nd.imm)
        return idx;
    }
    int32_t id = (int32_t)nodes.size();
    nodes.push_back(nd);
    bucket.push_back(id);
    return id;
  }

  bool is_const(int32_t id, uint64_t *val = nullptr) const {
    if (id < 0 || (size_t)id >= nodes.size() || nodes[(size_t)id].op != PV_CONST) return false;
    if (val) *val = nodes[(size_t)id].imm & bv_mask(nodes[(size_t)id].width);
    return true;
  }

  int32_t c_bool(bool b) { return b ? n_true : n_false; }
  int32_t c_bv(uint64_t v, uint32_t w) {
    if (w == 1) return (v & 1u) ? n_true : n_false;
    return emit_raw({PV_CONST, w, 0, -1, -1, -1, v & bv_mask(w)});
  }

  int32_t alloc_var(ProveVarMeta m) {
    int32_t vid = (int32_t)vars.size();
    vars.push_back(std::move(m));
    return vid;
  }
  int32_t var_node(int32_t vid) {
    return emit_raw({PV_VAR, vars[(size_t)vid].width, 0, vid, -1, -1, 0});
  }

  int32_t alloc_arr(ProveArrMeta m) {
    int32_t aid = (int32_t)arrs.size();
    arrs.push_back(std::move(m));
    return aid;
  }
  int32_t arr_node(int32_t aid) {
    return emit_raw({PV_ARR_VAR, arrs[(size_t)aid].elem_width, 0, aid, -1, -1, 0});
  }

  int32_t mk_not(int32_t a) {
    if (a == n_true) return n_false;
    if (a == n_false) return n_true;
    if (nodes[(size_t)a].op == PV_NOT) return (int32_t)nodes[(size_t)a].a;
    if (nodes[(size_t)a].op == PV_OR)
      return mk_and(mk_not((int32_t)nodes[(size_t)a].a), mk_not((int32_t)nodes[(size_t)a].b));
    return emit_raw({PV_NOT, 1, 0, a, -1, -1, 0});
  }
  int32_t mk_and(int32_t a, int32_t b) {
    if (a == n_false || b == n_false) return n_false;
    if (a == n_true) return b;
    if (b == n_true || a == b) return a;
    if (a > b) std::swap(a, b);
    return emit_raw({PV_AND, 1, 0, a, b, -1, 0});
  }
  int32_t mk_or(int32_t a, int32_t b) {
    if (a == n_true || b == n_true) return n_true;
    if (a == n_false) return b;
    if (b == n_false || a == b) return a;
    // Note: preserve operand order for PV_OR so `add_obl_rec` moves LHS (`is_err(result)`) into hypotheses first!
    return emit_raw({PV_OR, 1, 0, a, b, -1, 0});
  }
  int32_t mk_imp(int32_t a, int32_t b) {
    if (a == n_false || b == n_true || a == b) return n_true;
    if (a == n_true) return b;
    if (b == n_false) return mk_not(a);
    return emit_raw({PV_IMP, 1, 0, a, b, -1, 0});
  }
  int32_t mk_ite(int32_t c, int32_t t, int32_t e) {
    if (c == n_true || t == e) return t;
    if (c == n_false) return e;
    if (nodes[(size_t)t].width == 1) {
      if (t == n_false) return mk_and(mk_not(c), e);
      if (t == n_true) return mk_or(c, e);
      if (e == n_false) return mk_and(c, t);
      if (e == n_true) return mk_or(mk_not(c), t);
    }
    return emit_raw({PV_ITE, nodes[(size_t)t].width, 0, c, t, e, 0});
  }
  int32_t mk_unary(uint32_t op, uint32_t w, int32_t a) {
    uint64_t va = 0;
    if (is_const(a, &va)) {
      if (op == PV_BV_NOT) return c_bv(~va, w);
      if (op == PV_BV_NEG) return c_bv(uint64_t(0) - va, w);
      if (op == PV_BV_ZEXT || op == PV_BV_TRUNC) return c_bv(va, w);
      if (op == PV_BV_SEXT) return c_bv((uint64_t)bv_sext_s64(va, nodes[(size_t)a].width), w);
    }
    if ((op == PV_BV_ZEXT || op == PV_BV_SEXT || op == PV_BV_TRUNC) && nodes[(size_t)a].width == w) return a;
    return emit_raw({op, w, 0, a, -1, -1, 0});
  }
  int32_t mk_bin(uint32_t op, uint32_t w, int32_t a, int32_t b) {
    uint64_t va = 0, vb = 0;
    if (is_const(a, &va) && is_const(b, &vb)) {
      uint32_t aw = nodes[(size_t)a].width;
      if (op == PV_EQ) return c_bool(va == vb);
      if (op == PV_NE) return c_bool(va != vb);
      if (op == PV_ULT) return c_bool(va < vb);
      if (op == PV_ULE) return c_bool(va <= vb);
      if (op == PV_SLT) return c_bool(bv_sext_s64(va, aw) < bv_sext_s64(vb, aw));
      if (op == PV_SLE) return c_bool(bv_sext_s64(va, aw) <= bv_sext_s64(vb, aw));
      if (op == PV_BV_ADD) return c_bv(va + vb, w);
      if (op == PV_BV_SUB) return c_bv(va - vb, w);
      if (op == PV_BV_MUL) return c_bv(va * vb, w);
      if (op == PV_BV_AND) return c_bv(va & vb, w);
      if (op == PV_BV_OR) return c_bv(va | vb, w);
      if (op == PV_BV_XOR) return c_bv(va ^ vb, w);
      if (op == PV_BV_SHL) return c_bv(vb >= w ? 0 : (va << vb), w);
      if (op == PV_BV_LSHR) return c_bv(vb >= w ? 0 : (va >> vb), w);
    }
    if (op == PV_EQ && a == b) return n_true;
    if (op == PV_NE && a == b) return n_false;
    if (op == PV_EQ || op == PV_NE) {
      if (a > b) std::swap(a, b);
    }
    // `0 <=s zext64(x)` (from width < 64) is identically true because sign bit 63 is 0!
    if (op == PV_SLE && is_const(a, &va) && va == 0 && nodes[(size_t)b].op == PV_BV_ZEXT &&
        nodes[(size_t)b].width > nodes[(size_t)nodes[(size_t)b].a].width) {
      return n_true;
    }
    if (op == PV_SLT && is_const(b, &vb) && vb == 0 && nodes[(size_t)a].op == PV_BV_ZEXT &&
        nodes[(size_t)a].width > nodes[(size_t)nodes[(size_t)a].a].width) {
      return n_false;
    }
    if (op == PV_BV_ADD && is_const(b, &vb) && vb == 0) return a;
    if (op == PV_BV_ADD && is_const(a, &va) && va == 0) return b;
    if (op == PV_BV_SUB && is_const(b, &vb) && vb == 0) return a;
    if (op == PV_BV_SUB && a == b) return c_bv(0, w);
    if (op == PV_BV_SUB && nodes[(size_t)a].op == PV_BV_ADD) {
      if ((int32_t)nodes[(size_t)a].a == b) return (int32_t)nodes[(size_t)a].b;
      if ((int32_t)nodes[(size_t)a].b == b) return (int32_t)nodes[(size_t)a].a;
    }
    if (op == PV_BV_ADD && nodes[(size_t)a].op == PV_BV_SUB && (int32_t)nodes[(size_t)a].b == b) {
      return (int32_t)nodes[(size_t)a].a;
    }
    if (op == PV_BV_MUL && (is_const(a, &va) || is_const(b, &vb))) {
      const bool a_is_c = is_const(a, &va);
      uint64_t k = (a_is_c ? va : vb) & bv_mask(w);
      int32_t x = a_is_c ? b : a;
      if (k == 0) return c_bv(0, w);
      if (k == 1) return x;
      if (__builtin_popcountll(k) <= 8) {
        int32_t sum = -1;
        for (uint32_t bit = 0; bit < w; ++bit) {
          if ((k >> bit) & 1u) {
            int32_t term = (bit == 0) ? x : emit_raw({PV_BV_SHL, w, 0, x, c_bv(bit, w), -1, 0});
            sum = (sum < 0) ? term : mk_bin(PV_BV_ADD, w, sum, term);
          }
        }
        return sum;
      }
    }
    return emit_raw({op, w, 0, a, b, -1, 0});
  }
  int32_t mk_select(uint32_t w, int32_t arr, int32_t idx) {
    // Eager McCarthy read-over-write reduction: `select(store(A, i, v), j) == ite(i == j, v, select(A, j))`!
    if (arr >= 0 && nodes[(size_t)arr].op == PV_STORE) {
      const auto st = nodes[(size_t)arr];
      if ((int32_t)st.b == idx) return (int32_t)st.c;
      uint64_t qi = 0, si = 0;
      if (is_const(idx, &qi) && is_const((int32_t)st.b, &si) && qi != si)
        return mk_select(w, (int32_t)st.a, idx);
      int32_t prev_sel = mk_select(w, (int32_t)st.a, idx);
      int32_t eq_idx = mk_bin(PV_EQ, 1, (int32_t)st.b, idx);
      return mk_ite(eq_idx, (int32_t)st.c, prev_sel);
    }
    return emit_raw({PV_SELECT, w, 0, arr, idx, -1, 0});
  }
  int32_t mk_store(int32_t arr, int32_t idx, int32_t val) {
    return emit_raw({PV_STORE, nodes[(size_t)val].width, 0, arr, idx, val, 0});
  }
  int32_t mk_uf(uint32_t uf_id, uint32_t w, const std::vector<int32_t> &args) {
    uint32_t ar = (uint32_t)std::min<size_t>(args.size(), 3);
    int64_t a = ar >= 1 ? args[0] : -1;
    int64_t b = ar >= 2 ? args[1] : -1;
    int64_t c = ar >= 3 ? args[2] : -1;
    return emit_raw({PV_UF_APP, w, ar, a, b, c, uf_id});
  }

  void collect_node_syms(int32_t root, std::unordered_set<uint64_t> *syms, std::unordered_set<int32_t> *vis) const {
    if (root < 0 || (size_t)root >= nodes.size() || !vis->insert(root).second) return;
    const auto &nd = nodes[(size_t)root];
    if (nd.op == PV_VAR) { syms->insert((uint64_t(1) << 32) | (uint32_t)nd.a); return; }
    if (nd.op == PV_ARR_VAR) { syms->insert((uint64_t(2) << 32) | (uint32_t)nd.a); return; }
    if (nd.op == PV_UF_APP) syms->insert((uint64_t(3) << 32) | (uint32_t)nd.imm);
    if (nd.op != PV_CONST && nd.op != PV_NOP) {
      if (nd.a >= 0) collect_node_syms((int32_t)nd.a, syms, vis);
      if (nd.b >= 0) collect_node_syms((int32_t)nd.b, syms, vis);
      if (nd.c >= 0) collect_node_syms((int32_t)nd.c, syms, vis);
    }
  }

  int32_t slice_relevant_path(int32_t path_node, int32_t goal_node) {
    std::vector<int32_t> hyps;
    std::vector<std::pair<int32_t, bool>> stack = {{path_node, true}};
    while (!stack.empty()) {
      auto [u, pol] = stack.back();
      stack.pop_back();
      if (u < 0 || (size_t)u >= nodes.size()) continue;
      const auto &nd = nodes[(size_t)u];
      if (nd.op == PV_NOT) stack.push_back({(int32_t)nd.a, !pol});
      else if (pol && nd.op == PV_AND) { stack.push_back({(int32_t)nd.b, true}); stack.push_back({(int32_t)nd.a, true}); }
      else if (!pol && nd.op == PV_OR) { stack.push_back({(int32_t)nd.b, false}); stack.push_back({(int32_t)nd.a, false}); }
      else hyps.push_back(pol ? u : mk_not(u));
    }
    if (hyps.size() <= 2) return path_node;
    std::vector<std::unordered_set<uint64_t>> h_syms(hyps.size());
    for (size_t i = 0; i < hyps.size(); ++i) {
      std::unordered_set<int32_t> vis;
      collect_node_syms(hyps[i], &h_syms[i], &vis);
    }
    // Prune existential leaf symbols (`PV_VAR` / `PV_ARR_VAR`) that do not appear in `goal_node`
    // and appear in only 1 hypothesis (cannot bridge any contradiction; soundness guaranteed by SAT re-check on full_neg_vc!):
    std::unordered_set<uint64_t> goal_syms;
    { std::unordered_set<int32_t> vis; collect_node_syms(goal_node, &goal_syms, &vis); }
    std::vector<bool> alive(hyps.size(), true);
    bool pruned = true;
    while (pruned) {
      pruned = false;
      std::unordered_map<uint64_t, int> sym_freq;
      for (size_t i = 0; i < hyps.size(); ++i) {
        if (!alive[i]) continue;
        for (uint64_t s : h_syms[i]) sym_freq[s]++;
      }
      for (size_t i = 0; i < hyps.size(); ++i) {
        if (!alive[i]) continue;
        bool has_lonely_leaf = false;
        for (uint64_t s : h_syms[i]) {
          uint32_t kind_tag = (uint32_t)(s >> 32);
          if ((kind_tag == 1 || kind_tag == 2) && !goal_syms.count(s) && sym_freq[s] == 1) {
            has_lonely_leaf = true;
            break;
          }
        }
        if (has_lonely_leaf) {
          alive[i] = false;
          pruned = true;
        }
      }
    }

    std::unordered_set<uint64_t> active = goal_syms;
    std::vector<bool> kept(hyps.size(), false);
    bool changed = true;
    while (changed) {
      changed = false;
      for (size_t i = 0; i < hyps.size(); ++i) {
        if (!alive[i] || kept[i]) continue;
        bool hit = h_syms[i].empty(); // keep ground boolean constants/contradictions
        for (uint64_t s : h_syms[i]) if (active.count(s)) { hit = true; break; }
        if (hit) {
          kept[i] = true;
          for (uint64_t s : h_syms[i]) if (active.insert(s).second) changed = true;
        }
      }
    }
    int32_t out = n_true;
    for (size_t i = 0; i < hyps.size(); ++i) if (kept[i]) out = mk_and(out, hyps[i]);
    return out;
  }

  // Context-sensitive simplifier + unsigned<64 ZEXT-to-omega lowering under `path_node`:
  std::pair<int32_t, int32_t> prepare_vc_pair(int32_t path_node, int32_t goal_node) {
    std::unordered_map<int32_t, bool> known;
    std::vector<std::pair<int32_t, int32_t>> diseqs;
    std::vector<int32_t> unit_facts;
    std::vector<std::pair<int32_t, bool>> pending_ors;
    std::vector<std::pair<int32_t, bool>> stack = {{path_node, true}};
    bool unsat_units = false;
    auto drain_stack = [&]() {
      while (!stack.empty()) {
        auto [u, pol] = stack.back();
        stack.pop_back();
        if (u < 0 || (size_t)u >= nodes.size()) continue;
        if ((u == n_true && !pol) || (u == n_false && pol)) { unsat_units = true; return; }
        const auto nd = nodes[(size_t)u];
        if (nd.op == PV_NOT) { stack.push_back({(int32_t)nd.a, !pol}); continue; }
        if (pol && nd.op == PV_AND) { stack.push_back({(int32_t)nd.b, true}); stack.push_back({(int32_t)nd.a, true}); continue; }
        if (!pol && nd.op == PV_OR) { stack.push_back({(int32_t)nd.b, false}); stack.push_back({(int32_t)nd.a, false}); continue; }
        if (pol && nd.op == PV_OR) { pending_ors.push_back({u, true}); continue; }
        if (pol && nd.op == PV_IMP) { pending_ors.push_back({mk_or(mk_not((int32_t)nd.a), (int32_t)nd.b), true}); continue; }
        if (!pol && nd.op == PV_IMP) { stack.push_back({(int32_t)nd.b, false}); stack.push_back({(int32_t)nd.a, true}); continue; }
        if (!pol && nd.op == PV_AND) { pending_ors.push_back({u, false}); continue; }
        auto kit = known.find(u);
        if (kit != known.end()) {
          if (kit->second != pol) { unsat_units = true; return; }
          continue;
        }
        known[u] = pol;
        unit_facts.push_back(pol ? u : mk_not(u));
        if ((nd.op == PV_EQ && pol) || (nd.op == PV_NE && !pol)) {
          // Also emit `a <=s b` and `b <=s a` for 64-bit equalities so `PV_try_omega` propagates interval bounds across `==`!
          int32_t x = (int32_t)nd.a, y = (int32_t)nd.b;
          if (nodes[(size_t)x].width == 64) {
            unit_facts.push_back(mk_bin(PV_SLE, 1, x, y));
            unit_facts.push_back(mk_bin(PV_SLE, 1, y, x));
          }
        }
        if ((nd.op == PV_EQ && !pol) || (nd.op == PV_NE && pol)) {
          int32_t x = (int32_t)nd.a, y = (int32_t)nd.b;
          diseqs.push_back({x, y});
          known[mk_bin(PV_EQ, 1, x, y)] = false;
          known[mk_bin(PV_NE, 1, x, y)] = true;
          if (nodes[(size_t)x].width < 64) {
            int32_t zx = mk_unary(PV_BV_ZEXT, 64, x), zy = mk_unary(PV_BV_ZEXT, 64, y);
            known[mk_bin(PV_EQ, 1, zx, zy)] = false;
            known[mk_bin(PV_NE, 1, zx, zy)] = true;
          }
        }
        if (nd.op == PV_SLT || nd.op == PV_SLE || nd.op == PV_ULT || nd.op == PV_ULE) {
          uint32_t dual = (nd.op == PV_SLT) ? PV_SLE : (nd.op == PV_SLE) ? PV_SLT : (nd.op == PV_ULT) ? PV_ULE : PV_ULT;
          known[mk_bin(dual, 1, (int32_t)nd.b, (int32_t)nd.a)] = !pol;
        }
      }
    };
    drain_stack();
    if (unsat_units) return {n_false, n_true};
    // Unit-clause propagation over disjunctions (e.g. `is_err(res) || (bal == old_bal && ...)` under `is_ok(res)`!):
    std::function<bool(int32_t, bool *)> eval_known = [&](int32_t lit, bool *val) -> bool {
      bool flip = false;
      while (lit >= 0 && nodes[(size_t)lit].op == PV_NOT) { flip = !flip; lit = (int32_t)nodes[(size_t)lit].a; }
      if (lit == n_true) { *val = !flip; return true; }
      if (lit == n_false) { *val = flip; return true; }
      auto it = known.find(lit);
      if (it != known.end()) { *val = it->second ^ flip; return true; }
      const auto lnd = nodes[(size_t)lit];
      if (lnd.op == PV_AND) {
        bool va = false, vb = false;
        bool ka = eval_known((int32_t)lnd.a, &va), kb = eval_known((int32_t)lnd.b, &vb);
        if ((ka && !va) || (kb && !vb)) { *val = false ^ flip; return true; }
        if (ka && va && kb && vb) { *val = true ^ flip; return true; }
      } else if (lnd.op == PV_OR) {
        bool va = false, vb = false;
        bool ka = eval_known((int32_t)lnd.a, &va), kb = eval_known((int32_t)lnd.b, &vb);
        if ((ka && va) || (kb && vb)) { *val = true ^ flip; return true; }
        if (ka && !va && kb && !vb) { *val = false ^ flip; return true; }
      } else if (lnd.op == PV_IMP) {
        bool va = false, vb = false;
        bool ka = eval_known((int32_t)lnd.a, &va), kb = eval_known((int32_t)lnd.b, &vb);
        if ((ka && !va) || (kb && vb)) { *val = true ^ flip; return true; }
        if (ka && va && kb && !vb) { *val = false ^ flip; return true; }
      }
      return false;
    };
    bool progressed = true;
    while (progressed) {
      progressed = false;
      std::vector<std::pair<int32_t, bool>> cur_ors = std::move(pending_ors);
      pending_ors.clear();
      for (auto [u, pol] : cur_ors) {
        const auto nd = nodes[(size_t)u];
        int32_t la = pol ? (int32_t)nd.a : mk_not((int32_t)nd.a);
        int32_t lb = pol ? (int32_t)nd.b : mk_not((int32_t)nd.b);
        bool va = false, vb = false;
        bool ka = eval_known(la, &va), kb = eval_known(lb, &vb);
        if ((ka && va) || (kb && vb)) { progressed = true; continue; } // satisfied clause
        if (ka && !va) { stack.push_back({lb, true}); drain_stack(); if (unsat_units) return {n_false, n_true}; progressed = true; continue; }
        if (kb && !vb) { stack.push_back({la, true}); drain_stack(); if (unsat_units) return {n_false, n_true}; progressed = true; continue; }
        pending_ors.push_back({u, pol});
      }
    }

    int32_t extra_bounds = n_true;
    std::unordered_set<int32_t> zext_bounded;
    auto zext64_term = [&](auto &self, int32_t u) -> int32_t {
      uint32_t uw = nodes[(size_t)u].width;
      if (uw == 64) return u;
      uint64_t cv = 0;
      if (is_const(u, &cv)) return c_bv(cv, 64);
      const auto nd = nodes[(size_t)u];
      // If `u = a + b` (or `a - b`) and no-unsigned-overflow is known in `path_node`, `zext64(a +- b) == zext64(a) +- zext64(b)`!
      if (nd.op == PV_BV_ADD || nd.op == PV_BV_SUB) {
        uint32_t ovf_op = (nd.op == PV_BV_ADD) ? PV_ADD_OVF_U : PV_SUB_OVF_U;
        int32_t ovf_n = mk_bin(ovf_op, 1, (int32_t)nd.a, (int32_t)nd.b);
        auto it = known.find(ovf_n);
        bool no_ovf = (it != known.end() && !it->second);
        // Also for `a + 1` when `a < b` is known (`a < 2^w - 1`), `a + 1` cannot wrap unsigned!
        uint64_t kb = 0;
        if (!no_ovf && nd.op == PV_BV_ADD && is_const((int32_t)nd.b, &kb) && kb == 1) {
          for (const auto &[kn, kpol] : known) {
            const auto &knd = nodes[(size_t)kn];
            if (kpol && knd.op == PV_ULT && (int32_t)knd.a == (int32_t)nd.a) { no_ovf = true; break; }
            if (!kpol && knd.op == PV_ULE && (int32_t)knd.b == (int32_t)nd.a) { no_ovf = true; break; }
          }
        }
        if (no_ovf) {
          int32_t za = self(self, (int32_t)nd.a), zb = self(self, (int32_t)nd.b);
          return mk_bin(nd.op, 64, za, zb);
        }
      }
      int32_t z = mk_unary(PV_BV_ZEXT, 64, u);
      if (zext_bounded.insert(z).second) {
        extra_bounds = mk_and(extra_bounds, mk_and(mk_bin(PV_SLE, 1, c_bv(0, 64), z),
                                                   mk_bin(PV_SLE, 1, z, c_bv(bv_mask(uw), 64))));
      }
      return z;
    };

    // Build acyclic equality substitution map (`var/uf/select == const` or `var/uf == term`) from `unit_facts`:
    std::unordered_map<int32_t, int32_t> subst;
    auto find_rep = [&](int32_t x) {
      int guard = 0;
      while (subst.count(x) && guard++ < 64) x = subst[x];
      return x;
    };
    std::function<bool(int32_t, int32_t)> occurs_in = [&](int32_t target, int32_t expr) -> bool {
      expr = find_rep(expr);
      if (expr == target) return true;
      if (expr < 0 || (size_t)expr >= nodes.size()) return false;
      const auto &en = nodes[(size_t)expr];
      if (en.op == PV_CONST || en.op == PV_VAR || en.op == PV_ARR_VAR || en.op == PV_NOP) return false;
      if (en.a >= 0 && occurs_in(target, (int32_t)en.a)) return true;
      if (en.b >= 0 && occurs_in(target, (int32_t)en.b)) return true;
      if (en.c >= 0 && occurs_in(target, (int32_t)en.c)) return true;
      return false;
    };
    auto is_subst_lhs = [&](int32_t u) -> int {
      const auto &un = nodes[(size_t)u];
      if (un.op == PV_CONST) return 0;
      if (un.op == PV_VAR) return vars[(size_t)un.a].name == "$ovf_mid" ? 0 : 3;
      if (un.op == PV_UF_APP) return 2;   // then UF_SUM terms equal to summary fields!
      if (un.op == PV_SELECT) return 1;   // only substitute select -> const
      return 0;
    };
    for (size_t ui = 0; ui < unit_facts.size(); ++ui) {
      int32_t uf = unit_facts[ui];
      bool pol = true;
      int32_t u = uf;
      while (u >= 0 && nodes[(size_t)u].op == PV_NOT) { pol = !pol; u = (int32_t)nodes[(size_t)u].a; }
      if (u < 0) continue;
      const auto nd = nodes[(size_t)u];
      if (!((nd.op == PV_EQ && pol) || (nd.op == PV_NE && !pol))) continue;
      int32_t rx = find_rep((int32_t)nd.a), ry = find_rep((int32_t)nd.b);
      if (rx == ry || nodes[(size_t)rx].width == 1) continue;
      int px = is_subst_lhs(rx), py = is_subst_lhs(ry);
      if (px > 0 && (px > py || (px == py && rx > ry)) && !(px == 1 && nodes[(size_t)ry].op != PV_CONST)) {
        if (!occurs_in(rx, ry)) subst[rx] = ry;
      } else if (py > 0 && !(py == 1 && nodes[(size_t)rx].op != PV_CONST)) {
        if (!occurs_in(ry, rx)) subst[ry] = rx;
      }
    }

    std::unordered_map<int32_t, int32_t> rw_memo;
    bool in_goal_rewrite = true;
    const std::unordered_map<int32_t, bool> *ite_known = &known;
    std::function<int32_t(int32_t)> rewrite = [&](int32_t u) -> int32_t {
      if (u < 0) return -1;
      auto mit = rw_memo.find(u);
      if (mit != rw_memo.end()) return mit->second;
      int32_t rep = find_rep(u);
      if (rep != u) return rw_memo[u] = rewrite(rep);
      const auto nd = nodes[(size_t)u];
      if (nd.width == 1) {
        auto kit = known.find(u);
        if (kit != known.end()) return rw_memo[u] = c_bool(kit->second);
      }
      int32_t res = u;
      if (nd.op == PV_ITE) {
        int32_t rc = rewrite((int32_t)nd.a);
        if (rc != n_true && rc != n_false && ite_known) {
          int32_t lit = rc; bool flip = false;
          while (lit >= 0 && nodes[(size_t)lit].op == PV_NOT) { flip = !flip; lit = (int32_t)nodes[(size_t)lit].a; }
          auto ik = ite_known->find(lit);
          if (ik != ite_known->end()) rc = c_bool(ik->second ^ flip);
        }
        if (rc == n_true) res = rewrite((int32_t)nd.b);
        else if (rc == n_false) res = rewrite((int32_t)nd.c);
        else res = mk_ite(rc, rewrite((int32_t)nd.b), rewrite((int32_t)nd.c));
      } else if (nd.op == PV_SUB_OVF_U) {
        int32_t ra = rewrite((int32_t)nd.a), rb = rewrite((int32_t)nd.b);
        res = rewrite(mk_bin(PV_ULT, 1, ra, rb));
      } else if (nd.op == PV_ADD_OVF_U) {
        int32_t ra = rewrite((int32_t)nd.a), rb = rewrite((int32_t)nd.b);
        uint32_t aw = nodes[(size_t)ra].width;
        uint64_t ka = 0, kb = 0;
        if (is_const(ra, &ka) || is_const(rb, &kb)) {
          uint64_t ck = (is_const(ra, &ka) ? ka : kb) & bv_mask(aw);
          int32_t x = is_const(ra, &ka) ? rb : ra;
          res = (ck == 0) ? n_false : rewrite(mk_bin(PV_ULT, 1, c_bv(bv_mask(aw) - ck, aw), x));
        } else {
          res = mk_bin(PV_ADD_OVF_U, 1, ra, rb);
        }
      } else if (nd.op == PV_ADD_OVF_S || nd.op == PV_SUB_OVF_S) {
        int32_t ra = rewrite((int32_t)nd.a), rb = rewrite((int32_t)nd.b);
        uint32_t aw = nodes[(size_t)ra].width;
        uint64_t ka = 0, kb = 0;
        if (aw == 64 && (is_const(ra, &ka) || is_const(rb, &kb))) {
          // Exact signed 64-bit constant-operand overflow predicate as `PV_SLT` so `PV_try_omega` discharges it directly!
          if (nd.op == PV_ADD_OVF_S) {
            int64_t ck = (int64_t)(is_const(ra, &ka) ? ka : kb);
            int32_t x = is_const(ra, &ka) ? rb : ra;
            if (ck == 0) res = n_false;
            else if (ck > 0) res = mk_bin(PV_SLT, 1, c_bv((uint64_t)(INT64_MAX - ck), 64), x);
            else res = mk_bin(PV_SLT, 1, x, c_bv((uint64_t)(INT64_MIN - ck), 64));
          } else if (is_const(ra, &ka)) {
            int64_t ck = (int64_t)ka; // `ck - rb` overflows s64
            if (ck >= 0) res = mk_bin(PV_SLT, 1, rb, c_bv((uint64_t)(ck - INT64_MAX), 64));
            else res = mk_bin(PV_SLT, 1, c_bv((uint64_t)(ck - INT64_MIN), 64), rb);
          } else {
            int64_t ck = (int64_t)kb; // `ra - ck` overflows s64
            if (ck == 0) res = n_false;
            else if (ck > 0) res = mk_bin(PV_SLT, 1, ra, c_bv((uint64_t)(INT64_MIN + ck), 64));
            else res = mk_bin(PV_SLT, 1, c_bv((uint64_t)(INT64_MAX + ck), 64), ra);
          }
          if (!in_goal_rewrite && res != n_false) {
            // Keep BOTH `!PV_ADD_OVF_S`/`!PV_SUB_OVF_S` (for `PV_try_omega` `ovf_free`) AND the `PV_SLT` bound!
            res = mk_or(mk_bin(nd.op, 1, ra, rb), res);
          }
        } else {
          res = mk_bin(nd.op, 1, ra, rb);
        }
      } else if (nd.op == PV_ULT || nd.op == PV_ULE) {
        int32_t ra = rewrite((int32_t)nd.a), rb = rewrite((int32_t)nd.b);
        uint32_t aw = nodes[(size_t)ra].width;
        uint32_t sop = (nd.op == PV_ULT) ? PV_SLT : PV_SLE;
        uint64_t kb = 0, ka = 0;
        if (aw > 1 && aw < 64) {
          res = mk_bin(sop, 1, zext64_term(zext64_term, ra), zext64_term(zext64_term, rb));
        } else if (aw == 64 && is_const(rb, &kb) && (kb >> 63) == 0) {
          res = mk_and(mk_bin(PV_SLE, 1, c_bv(0, 64), ra), mk_bin(sop, 1, ra, rb));
        } else if (aw == 64 && is_const(ra, &ka) && ka == 0 && nd.op == PV_ULE) {
          res = n_true;
        } else {
          res = mk_bin(nd.op, 1, ra, rb);
        }
      } else if (nd.op == PV_NOT) {
        res = mk_not(rewrite((int32_t)nd.a));
      } else if (nd.op == PV_AND) {
        res = mk_and(rewrite((int32_t)nd.a), rewrite((int32_t)nd.b));
      } else if (nd.op == PV_OR) {
        res = mk_or(rewrite((int32_t)nd.a), rewrite((int32_t)nd.b));
      } else if (nd.op == PV_IMP) {
        res = mk_imp(rewrite((int32_t)nd.a), rewrite((int32_t)nd.b));
      } else if (nd.op != PV_CONST && nd.op != PV_VAR && nd.op != PV_ARR_VAR && nd.op != PV_NOP && nd.op != PV_UF_APP) {
        coax_t_PV_Node cp = nd;
        if (cp.a >= 0) cp.a = rewrite((int32_t)cp.a);
        if (cp.b >= 0) cp.b = rewrite((int32_t)cp.b);
        if (cp.c >= 0) cp.c = rewrite((int32_t)cp.c);
        if (cp.op == PV_EQ) res = mk_bin(PV_EQ, 1, (int32_t)cp.a, (int32_t)cp.b);
        else if (cp.op == PV_NE) res = mk_bin(PV_NE, 1, (int32_t)cp.a, (int32_t)cp.b);
        else if (cp.op == PV_BV_ADD || cp.op == PV_BV_SUB || cp.op == PV_BV_MUL || cp.op == PV_SLT || cp.op == PV_SLE)
          res = mk_bin(cp.op, cp.width, (int32_t)cp.a, (int32_t)cp.b);
        else res = emit_raw(cp);
      }
      return rw_memo[u] = res;
    };

    int32_t new_goal = rewrite(goal_node);
    in_goal_rewrite = false;
    // Rebuild simplified path from unit_facts + remaining pending_ors + extra_bounds!
    std::unordered_map<int32_t, bool> saved_known = std::move(known);
    ite_known = &saved_known;
    known.clear();
    for (const auto &[x, y] : diseqs) {
      if (nodes[(size_t)x].width < 64)
        known[mk_bin(PV_EQ, 1, mk_unary(PV_BV_ZEXT, 64, x), mk_unary(PV_BV_ZEXT, 64, y))] = false;
    }
    rw_memo.clear();
    int32_t new_path = extra_bounds;
    for (int32_t uf : unit_facts) new_path = mk_and(new_path, rewrite(uf));
    for (auto [u, pol] : pending_ors) new_path = mk_and(new_path, rewrite(pol ? u : mk_not(u)));
    (void)saved_known;
    return {new_path, new_goal};
  }

  ConeMapping extract_cone(int32_t root_ir, int32_t priority_ir = -1) const {
    ConeMapping out;
    if (root_ir < 0 || (size_t)root_ir >= nodes.size()) { out.overflow = true; return out; }
    std::vector<int32_t> reach;
    std::unordered_set<int32_t> seen;
    std::function<void(int32_t)> mark = [&](int32_t u) {
      if (u < 0 || !seen.insert(u).second) return;
      const auto &nd = nodes[(size_t)u];
      if (nd.op != PV_CONST && nd.op != PV_VAR && nd.op != PV_ARR_VAR && nd.op != PV_NOP) {
        if (nd.a >= 0) mark((int32_t)nd.a);
        if (nd.b >= 0) mark((int32_t)nd.b);
        if (nd.c >= 0) mark((int32_t)nd.c);
      }
      reach.push_back(u);
    };
    // Visit `priority_ir` (the negated goal!) FIRST so its integer terms get the first `OM_MAX_VARS` slots in `PV_try_omega`!
    if (priority_ir >= 0 && (size_t)priority_ir < nodes.size()) mark(priority_ir);
    mark(root_ir);
    if ((int32_t)reach.size() > DAG_MAX_CONE_NODES) { out.overflow = true; return out; }

    std::unordered_map<int32_t, int32_t> ir_to_sub;
    std::unordered_map<int32_t, int32_t> vid_map, aid_map;
    auto emit_one = [&](int32_t u) {
      const auto &nd = nodes[(size_t)u];
      coax_t_PV_Node cnd = nd;
      if (nd.op == PV_VAR) {
        int32_t gvid = (int32_t)nd.a;
        auto vit = vid_map.find(gvid);
        int32_t svid = -1;
        if (vit == vid_map.end()) {
          svid = (int32_t)out.sub_vid_to_global.size();
          if (svid >= DAG_MAX_CONE_VARS) { out.overflow = true; return; }
          vid_map[gvid] = svid;
          out.sub_vid_to_global.push_back(gvid);
        } else svid = vit->second;
        cnd.a = svid; cnd.imm = 0;
      } else if (nd.op == PV_ARR_VAR) {
        int32_t gaid = (int32_t)nd.a;
        auto ait = aid_map.find(gaid);
        int32_t said = -1;
        if (ait == aid_map.end()) {
          said = (int32_t)out.sub_aid_to_global.size();
          aid_map[gaid] = said;
          out.sub_aid_to_global.push_back(gaid);
        } else said = ait->second;
        cnd.a = said; cnd.imm = 0;
      } else if (nd.op != PV_CONST && nd.op != PV_NOP) {
        if (nd.a >= 0) cnd.a = ir_to_sub[(int32_t)nd.a];
        if (nd.b >= 0) cnd.b = ir_to_sub[(int32_t)nd.b];
        if (nd.c >= 0) cnd.c = ir_to_sub[(int32_t)nd.c];
      }
      int32_t sid = (int32_t)out.nodes.size();
      out.nodes.push_back(cnd);
      ir_to_sub[u] = sid;
    };
    auto deps_ready = [&](int32_t u) -> bool {
      const auto &nd = nodes[(size_t)u];
      if (nd.op == PV_CONST || nd.op == PV_VAR || nd.op == PV_ARR_VAR || nd.op == PV_NOP) return true;
      if (nd.a >= 0 && !ir_to_sub.count((int32_t)nd.a)) return false;
      if (nd.b >= 0 && !ir_to_sub.count((int32_t)nd.b)) return false;
      if (nd.c >= 0 && !ir_to_sub.count((int32_t)nd.c)) return false;
      return true;
    };
    std::function<void(int32_t)> emit_tree = [&](int32_t u) {
      if (u < 0 || ir_to_sub.count(u) || out.overflow) return;
      const auto &nd = nodes[(size_t)u];
      if (nd.op != PV_CONST && nd.op != PV_VAR && nd.op != PV_ARR_VAR && nd.op != PV_NOP) {
        if (nd.a >= 0) emit_tree((int32_t)nd.a);
        if (nd.b >= 0) emit_tree((int32_t)nd.b);
        if (nd.c >= 0) emit_tree((int32_t)nd.c);
      }
      if (!out.overflow && !ir_to_sub.count(u)) emit_one(u);
    };
    // Pass 1a: emit non-boolean subtrees of `priority_ir` (the goal!) first!
    for (int32_t u : reach) {
      if (priority_ir >= 0 && nodes[(size_t)u].width != 1 && deps_ready(u)) {
        // Stop once past priority_ir's prefix if priority_ir itself is reached
      }
    }
    if (priority_ir >= 0 && (size_t)priority_ir < nodes.size()) {
      std::unordered_set<int32_t> pvis;
      std::function<void(int32_t)> emit_prio_scalars = [&](int32_t u) {
        if (u < 0 || !pvis.insert(u).second || out.overflow) return;
        const auto &nd = nodes[(size_t)u];
        if (nd.width != 1) {
          if (!(nd.op == PV_VAR && vars[(size_t)nd.a].name == "$ovf_mid")) emit_tree(u);
          return;
        }
        if (nd.a >= 0) emit_prio_scalars((int32_t)nd.a);
        if (nd.b >= 0) emit_prio_scalars((int32_t)nd.b);
        if (nd.c >= 0) emit_prio_scalars((int32_t)nd.c);
      };
      emit_prio_scalars(priority_ir);
    }
    // Pass 1b: emit genuine 64-bit scalar terms (deferring `$ovf_mid` to Pass 1b' so domain bounds eliminate first):
    for (int32_t u : reach) {
      const auto &nd = nodes[(size_t)u];
      if (nd.op == PV_VAR && vars[(size_t)nd.a].name == "$ovf_mid") continue;
      if (nd.width == 64 && !(nd.op == PV_BV_ZEXT && nodes[(size_t)nd.a].op != PV_VAR)) {
        emit_tree(u);
        if (out.overflow) return out;
      }
    }
    for (int32_t u : reach) {
      const auto &nd = nodes[(size_t)u];
      if (nd.width == 64 && !(nd.op == PV_BV_ZEXT && nodes[(size_t)nd.a].op != PV_VAR)) {
        emit_tree(u);
        if (out.overflow) return out;
      }
    }
    // Pass 1c: emit remaining non-boolean (width != 1) nodes!
    for (int32_t u : reach) {
      if (!ir_to_sub.count(u) && nodes[(size_t)u].width != 1) emit_tree(u);
      if (out.overflow) return out;
    }
    // Pass 2: emit remaining nodes in post-order!
    for (int32_t u : reach) {
      if (!ir_to_sub.count(u)) emit_one(u);
      if (out.overflow) return out;
    }
    out.root = ir_to_sub[root_ir];
    return out;
  }
};

#endif  // !COAX_BOOTSTRAP_IMPORTER

}  // namespace coax::prove_detail
