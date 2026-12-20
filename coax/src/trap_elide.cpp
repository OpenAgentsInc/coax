// Relational interval & affine-bound proved trap elision and #no_traps / #decreases / #total verification.
#include "coax.h"
#include <algorithm>
#include <cstdlib>
#include <functional>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace coax {

bool trap_elide_disabled() {
  const char *v = std::getenv("COAX_NO_TRAP_ELIDE");
  return v && v[0] != '\0' && !(v[0] == '0' && v[1] == '\0');
}

namespace {

using I128 = __int128;

constexpr I128 I128_HI = (((I128)1) << 100);
constexpr I128 I128_LO = -I128_HI;

I128 clamp_i128(I128 x) {
  if (x > I128_HI) return I128_HI;
  if (x < I128_LO) return I128_LO;
  return x;
}

Type base_int_type(Type t) {
  if (!t) return nullptr;
  if (t->physical) t = t->physical;
  if (t->kind == TypeKind::enum_) t = t->elem;
  return (t && t->kind == TypeKind::integer) ? t : nullptr;
}

std::pair<I128, I128> int_type_bounds(Type t) {
  Type b = base_int_type(t);
  if (!b) return {I128_LO, I128_HI};
  if (b->is_signed) {
    if (b->bits >= 64) return {(I128)INT64_MIN, (I128)INT64_MAX};
    I128 lo = -(((I128)1) << (b->bits - 1));
    I128 hi = (((I128)1) << (b->bits - 1)) - 1;
    return {lo, hi};
  }
  if (b->bits >= 64) return {0, (I128)UINT64_MAX};
  return {0, (((I128)1) << b->bits) - 1};
}

std::string i128_str(I128 v) {
  if (v == 0) return "0";
  bool neg = v < 0;
  unsigned __int128 u = neg ? (unsigned __int128)(-v) : (unsigned __int128)v;
  std::string s;
  while (u > 0) {
    s.push_back((char)('0' + (int)(u % 10)));
    u /= 10;
  }
  if (neg) s.push_back('-');
  std::reverse(s.begin(), s.end());
  return s;
}

std::optional<I128> const_int_value(const Expr *e, int depth = 0) {
  if (!e || depth > 32) return std::nullopt;
  if (e->kind == ExprKind::int_lit) {
    Type b = base_int_type(e->type);
    if (e->negative) return (I128)(int64_t)e->int_value;
    if (b && b->is_signed) {
      if (b->bits == 8) return (I128)(int8_t)e->int_value;
      if (b->bits == 16) return (I128)(int16_t)e->int_value;
      if (b->bits == 32) return (I128)(int32_t)e->int_value;
      return (I128)(int64_t)e->int_value;
    }
    return (I128)(uint64_t)e->int_value;
  }
  if (e->kind == ExprKind::ct_value && e->ct && base_int_type(e->type)) {
    Type b = base_int_type(e->type);
    if (b->is_signed) {
      if (b->bits == 8) return (I128)(int8_t)e->ct->bits;
      if (b->bits == 16) return (I128)(int16_t)e->ct->bits;
      if (b->bits == 32) return (I128)(int32_t)e->ct->bits;
      return (I128)(int64_t)e->ct->bits;
    }
    return (I128)(uint64_t)e->ct->bits;
  }
  if (e->kind == ExprKind::ident && e->constant && e->constant->expr) {
    return const_int_value(e->constant->expr, depth + 1);
  }
  if (e->kind == ExprKind::unary && e->op == Tok::minus) {
    auto sub = const_int_value(e->lhs, depth + 1);
    if (!sub) return std::nullopt;
    I128 neg = -(*sub);
    auto [lo, hi] = int_type_bounds(e->type);
    if (neg >= lo && neg <= hi) return neg;
    return std::nullopt;
  }
  if (e->kind == ExprKind::cast && e->lhs && base_int_type(e->type) && base_int_type(e->lhs->type)) {
    auto sub = const_int_value(e->lhs, depth + 1);
    if (!sub) return std::nullopt;
    auto [lo, hi] = int_type_bounds(e->type);
    if (*sub >= lo && *sub <= hi) return *sub;
  }
  return std::nullopt;
}

struct LinTerm {
  int32_t sym = -1;
  I128 coeff = 0;
};

struct LinForm {
  I128 constant = 0;
  std::vector<LinTerm> terms; // sorted by sym, non-zero coeff, <= 6 terms

  static LinForm make_const(I128 c) {
    LinForm f;
    f.constant = clamp_i128(c);
    return f;
  }
  static LinForm make_sym(int32_t s, I128 c = 1) {
    LinForm f;
    if (c != 0) f.terms.push_back({s, c});
    return f;
  }
  bool is_const() const { return terms.empty(); }
  void normalize() {
    std::sort(terms.begin(), terms.end(), [](const LinTerm &a, const LinTerm &b) { return a.sym < b.sym; });
    size_t out = 0;
    for (size_t i = 0; i < terms.size(); ++i) {
      if (out > 0 && terms[out - 1].sym == terms[i].sym) {
        terms[out - 1].coeff = clamp_i128(terms[out - 1].coeff + terms[i].coeff);
      } else {
        terms[out++] = terms[i];
      }
    }
    terms.resize(out);
    out = 0;
    for (size_t i = 0; i < terms.size(); ++i) {
      if (terms[i].coeff != 0) terms[out++] = terms[i];
    }
    terms.resize(out);
    constant = clamp_i128(constant);
  }
  bool mentions(int32_t sym) const {
    for (const auto &t : terms)
      if (t.sym == sym) return true;
    return false;
  }
  I128 coeff_of(int32_t sym) const {
    for (const auto &t : terms)
      if (t.sym == sym) return t.coeff;
    return 0;
  }
};

std::optional<LinForm> lin_add(const LinForm &a, const LinForm &b, I128 scale_b = 1) {
  if (a.constant <= I128_LO / 2 || a.constant >= I128_HI / 2 ||
      b.constant <= I128_LO / 2 || b.constant >= I128_HI / 2)
    return std::nullopt;
  LinForm r;
  r.constant = clamp_i128(a.constant + scale_b * b.constant);
  r.terms = a.terms;
  for (const auto &t : b.terms) {
    if (t.coeff <= I128_LO / 4 || t.coeff >= I128_HI / 4) return std::nullopt;
    r.terms.push_back({t.sym, clamp_i128(scale_b * t.coeff)});
  }
  r.normalize();
  if (r.terms.size() > 6) return std::nullopt;
  return r;
}

std::optional<LinForm> lin_scale(const LinForm &a, I128 k) {
  if (k == 0) return LinForm::make_const(0);
  if (k < -((I128)1 << 32) || k > ((I128)1 << 32)) return std::nullopt;
  LinForm r;
  r.constant = clamp_i128(a.constant * k);
  for (const auto &t : a.terms) {
    if (t.coeff < -((I128)1 << 40) || t.coeff > ((I128)1 << 40)) return std::nullopt;
    r.terms.push_back({t.sym, clamp_i128(t.coeff * k)});
  }
  r.normalize();
  return r;
}

// Constraint: sum_i (terms[i].coeff * sym_i) <= rhs (with constant == 0)
struct LinLeq {
  std::vector<LinTerm> terms;
  I128 rhs = 0;
};

struct SymInfo {
  std::string debug_name;
  I128 type_lo = I128_LO;
  I128 type_hi = I128_HI;
};

struct BoundVal {
  I128 lo = I128_LO;
  I128 hi = I128_HI;
  bool non_zero = false;
  bool may_wrap = false;
  std::optional<LinForm> lin;
};

struct RelDomain {
  bool unreachable = false;
  std::vector<I128> lo;
  std::vector<I128> hi;
  std::vector<uint8_t> non_zero;
  std::vector<LinLeq> leqs; // <= 72 active linear inequalities

  void init_from_syms(const std::vector<SymInfo> &syms) {
    const size_t n = syms.size();
    lo.resize(n);
    hi.resize(n);
    non_zero.assign(n, 0);
    for (size_t i = 0; i < n; ++i) {
      lo[i] = syms[i].type_lo;
      hi[i] = syms[i].type_hi;
    }
  }

  void ensure_size(const std::vector<SymInfo> &syms) {
    while (lo.size() < syms.size()) {
      size_t i = lo.size();
      lo.push_back(syms[i].type_lo);
      hi.push_back(syms[i].type_hi);
      non_zero.push_back(0);
    }
  }

  void tighten_sym(int32_t s, I128 new_lo, I128 new_hi) {
    if (unreachable || s < 0 || (size_t)s >= lo.size()) return;
    if (new_lo > lo[(size_t)s]) lo[(size_t)s] = new_lo;
    if (new_hi < hi[(size_t)s]) hi[(size_t)s] = new_hi;
    if (non_zero[(size_t)s]) {
      if (lo[(size_t)s] == 0) lo[(size_t)s] = 1;
      if (hi[(size_t)s] == 0) hi[(size_t)s] = -1;
    }
    if (lo[(size_t)s] > 0 || hi[(size_t)s] < 0) non_zero[(size_t)s] = 1;
    if (lo[(size_t)s] > hi[(size_t)s]) unreachable = true;
  }

  void mark_non_zero(int32_t s) {
    if (unreachable || s < 0 || (size_t)s >= lo.size()) return;
    non_zero[(size_t)s] = 1;
    if (lo[(size_t)s] == 0) lo[(size_t)s] = 1;
    if (hi[(size_t)s] == 0) hi[(size_t)s] = -1;
    if (lo[(size_t)s] > hi[(size_t)s]) unreachable = true;
  }

  // Propagate intervals through active linear inequalities (2 passes).
  void propagate() {
    if (unreachable) return;
    for (int pass = 0; pass < 2 && !unreachable; ++pass) {
      for (const LinLeq &c : leqs) {
        if (c.terms.empty()) {
          if (0 > c.rhs) { unreachable = true; break; }
          continue;
        }
        for (size_t idx = 0; idx < c.terms.size(); ++idx) {
          // a_k * x_k <= rhs - sum_{j != k} a_j * x_j
          // Upper bound of (rhs - sum_{j != k} a_j * x_j) uses min(a_j * x_j):
          I128 rem_hi = c.rhs;
          bool bounded = true;
          for (size_t j = 0; j < c.terms.size(); ++j) {
            if (j == idx) continue;
            int32_t sj = c.terms[j].sym;
            if (sj < 0 || (size_t)sj >= lo.size()) { bounded = false; break; }
            I128 aj = c.terms[j].coeff;
            I128 min_term = aj > 0 ? lo[(size_t)sj] : hi[(size_t)sj];
            if (min_term <= I128_LO / 4 || min_term >= I128_HI / 4) { bounded = false; break; }
            rem_hi -= aj * min_term;
          }
          if (!bounded) continue;
          int32_t sk = c.terms[idx].sym;
          if (sk < 0 || (size_t)sk >= lo.size()) continue;
          I128 ak = c.terms[idx].coeff;
          if (ak > 0) {
            // x_k <= floor(rem_hi / ak)
            I128 q = rem_hi >= 0 ? (rem_hi / ak) : -((-rem_hi + ak - 1) / ak);
            tighten_sym(sk, I128_LO, q);
          } else if (ak < 0) {
            // (-ak) * x_k >= -rem_hi  =>  x_k >= ceil((-rem_hi) / (-ak))
            I128 pos_a = -ak;
            I128 need = -rem_hi;
            I128 q = need >= 0 ? ((need + pos_a - 1) / pos_a) : -((-need) / pos_a);
            tighten_sym(sk, q, I128_HI);
          }
          if (unreachable) break;
        }
      }
    }
  }

  // Add linear inequality `f <= 0` (i.e. sum a_i * x_i <= -f.constant)
  void add_lin_leq_zero(const LinForm &f) {
    if (unreachable) return;
    if (f.terms.empty()) {
      if (f.constant > 0) unreachable = true;
      return;
    }
    I128 rhs = -f.constant;
    if (f.terms.size() == 1) {
      int32_t s = f.terms[0].sym;
      I128 a = f.terms[0].coeff;
      if (a > 0) {
        I128 q = rhs >= 0 ? (rhs / a) : -((-rhs + a - 1) / a);
        tighten_sym(s, I128_LO, q);
      } else if (a < 0) {
        I128 pos_a = -a;
        I128 need = -rhs;
        I128 q = need >= 0 ? ((need + pos_a - 1) / pos_a) : -((-need) / pos_a);
        tighten_sym(s, q, I128_HI);
      }
      propagate();
      return;
    }
    // Deduplicate/strengthen identical term vector
    for (LinLeq &existing : leqs) {
      if (existing.terms.size() == f.terms.size()) {
        bool same = true;
        for (size_t i = 0; i < f.terms.size(); ++i) {
          if (existing.terms[i].sym != f.terms[i].sym || existing.terms[i].coeff != f.terms[i].coeff) {
            same = false;
            break;
          }
        }
        if (same) {
          if (rhs < existing.rhs) existing.rhs = rhs;
          propagate();
          return;
        }
      }
    }
    if (leqs.size() < 72) {
      leqs.push_back({f.terms, rhs});
    }
    propagate();
  }

  void add_lin_eq_zero(const LinForm &f) {
    add_lin_leq_zero(f);
    if (auto neg = lin_scale(f, -1)) add_lin_leq_zero(*neg);
  }

  // Havoc symbol `s` on reassignment `s = new_val` (first handles self-updates like `s = s + c`!).
  void assign_sym(int32_t s, const SymInfo &info, const BoundVal &rhs) {
    if (unreachable || s < 0 || (size_t)s >= lo.size()) return;
    // Special case: invertible affine self-update `s := s + delta` (coeff_of(s) == 1)!
    if (rhs.lin && rhs.lin->coeff_of(s) == 1) {
      // Old s = s_new - rest, where rest = rhs.lin - 1*s!
      LinForm rest = *rhs.lin;
      for (auto &t : rest.terms)
        if (t.sym == s) t.coeff = 0;
      rest.normalize();
      if (rest.is_const()) {
        I128 delta = rest.constant;
        if (lo[(size_t)s] > I128_LO / 2) lo[(size_t)s] = std::max(info.type_lo, lo[(size_t)s] + delta);
        else lo[(size_t)s] = info.type_lo;
        if (hi[(size_t)s] < I128_HI / 2) hi[(size_t)s] = std::min(info.type_hi, hi[(size_t)s] + delta);
        else hi[(size_t)s] = info.type_hi;
        non_zero[(size_t)s] = (lo[(size_t)s] > 0 || hi[(size_t)s] < 0) ? 1 : 0;
        for (LinLeq &c : leqs) {
          for (const auto &t : c.terms) {
            if (t.sym == s) {
              // a_s * s_old + others <= rhs  <=>  a_s * (s_new - delta) + others <= rhs  <=>  a_s * s_new + others <= rhs + a_s * delta
              c.rhs = clamp_i128(c.rhs + t.coeff * delta);
              break;
            }
          }
        }
        tighten_sym(s, std::max(info.type_lo, rhs.lo), std::min(info.type_hi, rhs.hi));
        if (rhs.non_zero) mark_non_zero(s);
        propagate();
        return;
      }
      // General affine self-update `s_new = s_old + rest` (rest does not mention s):
      // Substitute `s_old = s_new - rest` into existing leqs!
      std::vector<LinLeq> updated;
      updated.reserve(leqs.size());
      for (const LinLeq &c : leqs) {
        I128 a_s = 0;
        for (const auto &t : c.terms)
          if (t.sym == s) { a_s = t.coeff; break; }
        if (a_s == 0) {
          updated.push_back(c);
          continue;
        }
        // c.terms has a_s * s_new - a_s * rest <= c.rhs
        LinForm lf;
        lf.constant = -c.rhs;
        lf.terms = c.terms;
        auto scaled_rest = lin_scale(rest, -a_s);
        if (scaled_rest) {
          if (auto comb = lin_add(lf, *scaled_rest, 1)) {
            if (!comb->terms.empty() && comb->terms.size() <= 6) {
              updated.push_back({comb->terms, -comb->constant});
            }
          }
        }
      }
      leqs = std::move(updated);
      lo[(size_t)s] = std::max(info.type_lo, rhs.lo);
      hi[(size_t)s] = std::min(info.type_hi, rhs.hi);
      non_zero[(size_t)s] = (rhs.non_zero || lo[(size_t)s] > 0 || hi[(size_t)s] < 0) ? 1 : 0;
      propagate();
      return;
    }

    // Non-invertible assignment: eliminate `s` between pairs of constraints (1-step Fourier-Motzkin)
    // so transitive facts over remaining variables survive!
    havoc_sym(s, info);
    lo[(size_t)s] = std::max(info.type_lo, rhs.lo);
    hi[(size_t)s] = std::min(info.type_hi, rhs.hi);
    non_zero[(size_t)s] = (rhs.non_zero || lo[(size_t)s] > 0 || hi[(size_t)s] < 0) ? 1 : 0;
    if (rhs.lin && !rhs.lin->mentions(s)) {
      // s - rhs.lin == 0
      if (auto diff = lin_add(LinForm::make_sym(s, 1), *rhs.lin, -1)) {
        add_lin_eq_zero(*diff);
      }
    } else {
      propagate();
    }
  }

  void havoc_sym(int32_t s, const SymInfo &info) {
    if (unreachable || s < 0 || (size_t)s >= lo.size()) return;
    std::vector<LinLeq> pos, neg, keep;
    for (const LinLeq &c : leqs) {
      I128 a = 0;
      for (const auto &t : c.terms)
        if (t.sym == s) { a = t.coeff; break; }
      if (a == 0) keep.push_back(c);
      else if (a == 1) pos.push_back(c);
      else if (a == -1) neg.push_back(c);
    }
    for (const LinLeq &p : pos) {
      for (const LinLeq &n : neg) {
        if (keep.size() >= 72) break;
        LinForm f1, f2;
        f1.constant = -p.rhs; f1.terms = p.terms;
        f2.constant = -n.rhs; f2.terms = n.terms;
        if (auto comb = lin_add(f1, f2, 1)) {
          if (!comb->terms.empty() && comb->terms.size() <= 6) {
            keep.push_back({comb->terms, -comb->constant});
          }
        }
      }
    }
    leqs = std::move(keep);
    lo[(size_t)s] = info.type_lo;
    hi[(size_t)s] = info.type_hi;
    non_zero[(size_t)s] = (info.type_lo > 0 || info.type_hi < 0) ? 1 : 0;
  }

  // Compute tightest upper bound on `f` (`f.constant + sum a_i * sym_i`) using intervals + active `leqs`!
  I128 upper_bound(const LinForm &f, int depth = 0) const {
    if (unreachable) return I128_LO;
    // 1. Direct interval sum:
    I128 best = f.constant;
    bool iv_ok = true;
    for (const auto &t : f.terms) {
      if (t.sym < 0 || (size_t)t.sym >= lo.size()) { iv_ok = false; break; }
      I128 b = t.coeff > 0 ? hi[(size_t)t.sym] : lo[(size_t)t.sym];
      if (b <= I128_LO / 4 || b >= I128_HI / 4) { iv_ok = false; break; }
      best += t.coeff * b;
    }
    if (!iv_ok) best = I128_HI;
    if (f.terms.empty() || depth >= 3) return clamp_i128(best);

    // 2. Rewrite using any active constraint `c` that cancels a term of `f` with matching sign!
    // Specifically, if `f = C + sum f_i x_i` and `c` says `sum c_i x_i <= rhs`:
    // Whenever `k >= 1` and `f = (f - k*c) + k*c <= upper_bound(f - k*c) + k*rhs`!
    for (const LinLeq &c : leqs) {
      for (const auto &ft : f.terms) {
        for (const auto &ct : c.terms) {
          if (ft.sym != ct.sym) continue;
          // Cancel `ft.sym` if `ft.coeff` is a positive integer multiple of `ct.coeff`!
          if ((ft.coeff > 0 && ct.coeff > 0 && ft.coeff % ct.coeff == 0) ||
              (ft.coeff < 0 && ct.coeff < 0 && (-ft.coeff) % (-ct.coeff) == 0)) {
            I128 k = ft.coeff > 0 ? (ft.coeff / ct.coeff) : ((-ft.coeff) / (-ct.coeff));
            if (k <= 0 || k > 1024) continue;
            // Residual `res = f - k * (sum c_i x_i) + k * rhs`
            LinForm cf;
            cf.constant = -c.rhs;
            cf.terms = c.terms;
            if (auto rem = lin_add(f, cf, -k)) {
              // Note: `f = rem + k * (cf)`, and `cf <= 0` so `k * cf <= 0` => `f <= rem`!
              if (rem->terms.size() <= f.terms.size()) {
                I128 cand = upper_bound(*rem, depth + 1);
                if (cand < best) best = cand;
              }
            }
          }
        }
      }
    }
    return clamp_i128(best);
  }

  I128 lower_bound(const LinForm &f) const {
    if (unreachable) return I128_HI;
    if (auto neg = lin_scale(f, -1)) {
      I128 u = upper_bound(*neg, 0);
      if (u >= I128_HI) return I128_LO;
      if (u <= I128_LO) return I128_HI;
      return -u;
    }
    return I128_LO;
  }

  static RelDomain join(const RelDomain &a, const RelDomain &b) {
    if (a.unreachable) return b;
    if (b.unreachable) return a;
    RelDomain r;
    const size_t n = std::min(a.lo.size(), b.lo.size());
    r.lo.resize(n);
    r.hi.resize(n);
    r.non_zero.resize(n);
    for (size_t i = 0; i < n; ++i) {
      r.lo[i] = std::min(a.lo[i], b.lo[i]);
      r.hi[i] = std::max(a.hi[i], b.hi[i]);
      r.non_zero[i] = (a.non_zero[i] && b.non_zero[i]) ? 1 : 0;
    }
    // Keep any linear inequality over in-range symbols of `a` entailed by `b` (and vice versa).
    auto in_range = [&](const LinLeq &c) {
      for (const auto &t : c.terms)
        if (t.sym < 0 || (size_t)t.sym >= n) return false;
      return !c.terms.empty();
    };
    auto merge_from = [&](const std::vector<LinLeq> &src, const RelDomain &other) {
      for (const LinLeq &c : src) {
        if (r.leqs.size() >= 72) break;
        if (!in_range(c)) continue;
        LinForm lf;
        lf.constant = 0;
        lf.terms = c.terms;
        I128 o_up = other.upper_bound(lf);
        if (o_up >= I128_HI / 2) continue;
        I128 new_rhs = std::max(c.rhs, o_up);
        bool dup = false;
        for (LinLeq &ex : r.leqs) {
          if (ex.terms.size() == c.terms.size()) {
            bool same = true;
            for (size_t k = 0; k < c.terms.size(); ++k) {
              if (ex.terms[k].sym != c.terms[k].sym || ex.terms[k].coeff != c.terms[k].coeff) {
                same = false;
                break;
              }
            }
            if (same) {
              ex.rhs = std::min(ex.rhs, new_rhs);
              dup = true;
              break;
            }
          }
        }
        if (!dup) r.leqs.push_back({c.terms, new_rhs});
      }
    };
    merge_from(a.leqs, b);
    merge_from(b.leqs, a);
    return r;
  }
};

constexpr uint32_t DECREASES_ALLOWED_EFFECTS = 8u | 16u;     // computes | reads | traps
constexpr uint32_t TOTAL_ALLOWED_EFFECTS = 16u | 32u;        // computes | reads | writes

uint32_t te_declared_effects(const ProcDecl *p) {
  if (!p || !p->effect_present || p->pure_decl) return 0;
  uint32_t bits = 0;
  for (const EffectName &name : p->effect_names) {
    const int64_t b = EC_name({name.name.data, name.name.count});
    if (b > 0) bits |= (uint32_t)b;
  }
  return bits;
}

std::string te_effect_names(uint32_t mask) {
  static const std::pair<const char *, uint32_t> table[] = {
      {"io", 1u},      {"foreign", 2u},     {"traps", 8u},        {"reads", 16u},     {"writes", 32u},
      {"unsafe", 512u}, {"clock", 1024u},    {"suspends", 2048u},  {"allocates", 4096u},
  };
  std::string out;
  for (const auto &[name, bit] : table) {
    if (mask & bit) {
      if (!out.empty()) out += ", ";
      out += name;
    }
  }
  return out.empty() ? std::string("disallowed capability") : out;
}

bool te_borrowed_place(const Expr *e) {
  if (!e) return false;
  if (e->kind == ExprKind::index && e->lhs && e->lhs->type &&
      (e->lhs->type->kind == TypeKind::view || e->lhs->type->kind == TypeKind::string_))
    return true;
  return (e->kind == ExprKind::field || e->kind == ExprKind::index) && te_borrowed_place(e->lhs);
}

struct PureMeasureScan {
  std::unordered_set<const ProcDecl *> visited_procs;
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
      fail(call_loc, "calls #foreign procedure '" + to_std(callee->name) + "'");
      return;
    }
    if (callee->effect_present && !callee->pure_decl) {
      const uint32_t bad = te_declared_effects(callee) & ~DECREASES_ALLOWED_EFFECTS;
      if (bad != 0) {
        fail(call_loc, "calls '" + to_std(callee->name) + "' whose #effects allow " + te_effect_names(bad));
        return;
      }
    }
    if (!visited_procs.insert(callee).second) return;
    for (const ContractClause &c : callee->contracts) scan_expr(c.expr, call_loc);
    for (const Expr *d : callee->decreases) scan_expr(d, call_loc);
    scan_stmt(callee->body, call_loc, to_std(callee->name));
  }

  void scan_expr(const Expr *e, Loc root_loc) {
    if (!e || !reason.empty()) return;
    const Loc at = root_loc.line ? root_loc : e->loc;
    if (e->kind == ExprKind::try_) {
      fail(e->loc, "'try' is not allowed inside #decreases");
      return;
    }
    if (e->kind == ExprKind::run) {
      fail(e->loc, "'#run' is not allowed inside #decreases");
      return;
    }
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
    if (s->kind == StmtKind::assign && te_borrowed_place(s->target)) {
      fail(call_loc, "mutates state ('writes') via '" + via + "'");
      return;
    }
    scan_expr(s->expr, call_loc);
    scan_expr(s->expr2, call_loc);
    scan_expr(s->target, call_loc);
    for (const Expr *d : s->decreases) scan_expr(d, call_loc);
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

Tok assign_binop(Tok op) {
  switch (op) {
    case Tok::plus_equal: return Tok::plus;
    case Tok::minus_equal: return Tok::minus;
    case Tok::star_equal: return Tok::star;
    case Tok::slash_equal: return Tok::slash;
    case Tok::percent_equal: return Tok::percent;
    case Tok::shl_equal: return Tok::shl;
    case Tok::shr_equal: return Tok::shr;
    case Tok::amp_equal: return Tok::amp;
    case Tok::pipe_equal: return Tok::pipe;
    case Tok::caret_equal: return Tok::caret;
    default: return Tok::eof;
  }
}

enum class ModDir : uint8_t { none = 0, non_decreasing = 1, non_increasing = 2, arbitrary = 3 };

struct LoopModScan {
  std::map<std::string, ModDir> var_dir;

  void record_dir(const std::string &name, ModDir d) {
    auto it = var_dir.find(name);
    if (it == var_dir.end()) var_dir[name] = d;
    else if (it->second != d) it->second = ModDir::arbitrary;
  }

  static bool known_nonneg_step(const Expr *e) {
    if (!e) return false;
    if (auto c = const_int_value(e)) return *c >= 0 && *c <= ((I128)1 << 30);
    Type b = base_int_type(e->type);
    if (b && !b->is_signed && b->bits <= 32) return true;
    return false;
  }

  void walk(const Stmt *s, std::unordered_set<std::string> &inner_shadow) {
    if (!s) return;
    switch (s->kind) {
      case StmtKind::block: {
        std::vector<std::string> added;
        for (const Stmt *c : s->body) {
          if (c && c->kind == StmtKind::var) {
            std::string nm = to_std(c->name);
            if (inner_shadow.insert(nm).second) added.push_back(nm);
          }
          walk(c, inner_shadow);
        }
        for (const std::string &nm : added) inner_shadow.erase(nm);
        return;
      }
      case StmtKind::assign: {
        if (s->target && s->target->kind == ExprKind::ident && !s->target->constant) {
          std::string nm = to_std(s->target->text);
          if (!inner_shadow.count(nm)) {
            ModDir d = ModDir::arbitrary;
            if (s->op == Tok::plus_equal && known_nonneg_step(s->expr)) d = ModDir::non_decreasing;
            else if (s->op == Tok::minus_equal && known_nonneg_step(s->expr)) d = ModDir::non_increasing;
            else if ((s->op == Tok::shr_equal || s->op == Tok::slash_equal) && known_nonneg_step(s->expr)) {
              if (auto c = const_int_value(s->expr); c && (s->op == Tok::shr_equal ? *c >= 0 : *c >= 1))
                d = ModDir::non_increasing;
            } else if (s->op == Tok::equal && s->expr && s->expr->kind == ExprKind::binary &&
                       s->expr->lhs && s->expr->lhs->kind == ExprKind::ident &&
                       s->expr->lhs->text.count == s->target->text.count &&
                       memcmp(s->expr->lhs->text.data, s->target->text.data, (size_t)s->target->text.count) == 0) {
              if (s->expr->op == Tok::plus && known_nonneg_step(s->expr->rhs)) d = ModDir::non_decreasing;
              else if (s->expr->op == Tok::minus && known_nonneg_step(s->expr->rhs)) d = ModDir::non_increasing;
            }
            record_dir(nm, d);
          }
        }
        return;
      }
      case StmtKind::for_range:
      case StmtKind::for_each:
      case StmtKind::lease_:
      case StmtKind::parallel_for: {
        std::vector<std::string> added;
        std::string n1 = to_std(s->name);
        if (!n1.empty() && inner_shadow.insert(n1).second) added.push_back(n1);
        if (s->name2.count > 0) {
          std::string n2 = to_std(s->name2);
          if (inner_shadow.insert(n2).second) added.push_back(n2);
        }
        for (const Stmt *vs : s->body) {
          if (vs && vs->name.count > 0) {
            std::string vn = to_std(vs->name);
            if (inner_shadow.insert(vn).second) added.push_back(vn);
          }
        }
        walk(s->then_, inner_shadow);
        for (const std::string &nm : added) inner_shadow.erase(nm);
        return;
      }
      case StmtKind::switch_:
        for (const SwitchCase *arm : s->cases) {
          std::string bname;
          bool added = false;
          if (arm->binding) {
            bname = to_std(arm->binding->name);
            added = inner_shadow.insert(bname).second;
          }
          walk(arm->body, inner_shadow);
          if (added) inner_shadow.erase(bname);
        }
        return;
      default:
        for (const Stmt *c : s->body) walk(c, inner_shadow);
        walk(s->then_, inner_shadow);
        walk(s->else_, inner_shadow);
        return;
    }
  }
};

std::string expr_short_text(const Expr *e, int depth = 0) {
  if (!e || depth > 3) return "...";
  switch (e->kind) {
    case ExprKind::int_lit:
      if (auto c = const_int_value(e)) return i128_str(*c);
      return std::to_string(e->int_value);
    case ExprKind::ident: return to_std(e->text);
    case ExprKind::field:
      if (e->field_index == -2) return expr_short_text(e->lhs, depth + 1) + ".count";
      return expr_short_text(e->lhs, depth + 1) + "." + to_std(e->text);
    case ExprKind::binary: {
      const char *op = "?";
      switch (e->op) {
        case Tok::plus: op = " + "; break;
        case Tok::minus: op = " - "; break;
        case Tok::star: op = " * "; break;
        case Tok::slash: op = " / "; break;
        case Tok::percent: op = " % "; break;
        case Tok::shl: op = " << "; break;
        case Tok::shr: op = " >> "; break;
        case Tok::amp: op = " & "; break;
        default: break;
      }
      return expr_short_text(e->lhs, depth + 1) + op + expr_short_text(e->rhs, depth + 1);
    }
    default: return "expr";
  }
}

struct ProcTrapAnalyzer {
  const File *file = nullptr;
  const ProcDecl *proc = nullptr;
  const EmitOptions &opts;
  TrapElidePlan &plan;
  bool proc_hot = false;
  bool enforce_no_traps = false;
  bool silent_trial = false;
  bool ok = true;
  std::unordered_set<int32_t> wrapped_syms;

  std::vector<SymInfo> syms;
  struct ScopeFrame {
    std::unordered_map<std::string, int32_t> int_vars;
    std::unordered_map<std::string, int32_t> count_vars;
    std::unordered_map<std::string, int32_t> opt_tag_vars;
  };
  std::vector<ScopeFrame> scopes;
  std::vector<std::vector<RelDomain> *> continue_sinks;

  int32_t new_sym(const std::string &name, I128 tlo, I128 thi, RelDomain *dom) {
    int32_t id = (int32_t)syms.size();
    syms.push_back({name, tlo, thi});
    if (dom) dom->ensure_size(syms);
    return id;
  }

  void declare_binding(Str name, Type t, RelDomain *dom) {
    if (scopes.empty()) scopes.emplace_back();
    std::string nm = to_std(name);
    scopes.back().int_vars.erase(nm);
    scopes.back().count_vars.erase(nm);
    scopes.back().opt_tag_vars.erase(nm);
    if (base_int_type(t)) {
      auto [tlo, thi] = int_type_bounds(t);
      int32_t id = new_sym(nm, tlo, thi, dom);
      scopes.back().int_vars[nm] = id;
    } else if (t && (t->kind == TypeKind::view || t->kind == TypeKind::string_)) {
      int32_t id = new_sym(nm + ".count", 0, (I128)INT64_MAX, dom);
      scopes.back().count_vars[nm] = id;
    } else if (t && t->kind == TypeKind::optional) {
      int32_t id = new_sym(nm + ".has", 0, 1, dom);
      scopes.back().opt_tag_vars[nm] = id;
    }
  }

  void pop_scope(RelDomain &dom) {
    if (scopes.empty()) return;
    if (!dom.unreachable) {
      std::vector<int32_t> dead;
      dead.reserve(scopes.back().int_vars.size() + scopes.back().count_vars.size());
      for (const auto &kv : scopes.back().int_vars) dead.push_back(kv.second);
      for (const auto &kv : scopes.back().count_vars) dead.push_back(kv.second);
      for (const auto &kv : scopes.back().opt_tag_vars) dead.push_back(kv.second);
      std::sort(dead.begin(), dead.end());
      for (int32_t sym : dead) {
        if (sym >= 0 && (size_t)sym < syms.size()) dom.havoc_sym(sym, syms[(size_t)sym]);
      }
    }
    scopes.pop_back();
  }

  int32_t find_int_sym(Str name) const {
    std::string nm = to_std(name);
    for (size_t i = scopes.size(); i-- > 0;) {
      auto it = scopes[i].int_vars.find(nm);
      if (it != scopes[i].int_vars.end()) return it->second;
    }
    return -1;
  }

  int32_t find_count_sym(Str name) const {
    std::string nm = to_std(name);
    for (size_t i = scopes.size(); i-- > 0;) {
      auto it = scopes[i].count_vars.find(nm);
      if (it != scopes[i].count_vars.end()) return it->second;
    }
    return -1;
  }

  int32_t find_opt_tag_sym(Str name) const {
    std::string nm = to_std(name);
    for (size_t i = scopes.size(); i-- > 0;) {
      auto it = scopes[i].opt_tag_vars.find(nm);
      if (it != scopes[i].opt_tag_vars.end()) return it->second;
    }
    return -1;
  }

  void record_elided_expr(const Expr *e, bool had_runtime_check) {
    if (silent_trial) return;
    plan.no_trap_exprs.insert(e);
    if (had_runtime_check) {
      if (plan.elided_exprs.insert(e).second) {
        plan.summaries[proc].elided_count++;
      }
    }
  }

  void record_retained(Loc loc, const std::string &kind, const std::string &cond, bool in_loop) {
    if (silent_trial) return;
    ProcTrapSummary &sum = plan.summaries[proc];
    sum.retained.push_back({loc, kind, cond, in_loop || proc_hot});
    if (enforce_no_traps) {
      std::string dir = proc->total ? "#total" : "#no_traps";
      error_at(file->src, loc, "E0920",
               "unproved " + kind + " in " + dir + " procedure '" + to_std(proc->name) + "': need " + cond);
      ok = false;
    }
  }

  I128 slice_len_max(const Expr *col, const RelDomain &dom, std::optional<LinForm> *out_lin, I128 *out_lo) const {
    if (!col || !col->type) {
      if (out_lo) *out_lo = 0;
      return (I128)INT64_MAX;
    }
    if (col->type->kind == TypeKind::array) {
      I128 len = (I128)col->type->length;
      if (out_lin) *out_lin = LinForm::make_const(len);
      if (out_lo) *out_lo = len;
      return len;
    }
    if (col->kind == ExprKind::ident && !col->constant) {
      int32_t csym = find_count_sym(col->text);
      if (csym >= 0 && (size_t)csym < dom.lo.size()) {
        LinForm lf = LinForm::make_sym(csym, 1);
        if (out_lin) *out_lin = lf;
        if (out_lo) *out_lo = std::max<I128>(0, dom.lower_bound(lf));
        return std::min<I128>((I128)INT64_MAX, dom.upper_bound(lf));
      }
    }
    if (out_lo) *out_lo = 0;
    return (I128)INT64_MAX;
  }

  BoundVal eval_expr(const Expr *e, const RelDomain &dom, bool record_sites, bool in_loop) {
    BoundVal res;
    if (!e || dom.unreachable) return res;
    if (Type b = base_int_type(e->type)) {
      auto [tlo, thi] = int_type_bounds(b);
      res.lo = tlo;
      res.hi = thi;
    }

    if (auto c = const_int_value(e)) {
      res.lo = *c;
      res.hi = *c;
      res.non_zero = (*c != 0);
      res.lin = LinForm::make_const(*c);
      if (record_sites && ((e->own_effects & 2) || (e->own_effects & 4))) {
        bool nontrivial = (e->kind == ExprKind::unary && e->op == Tok::minus) ||
                          (e->kind == ExprKind::cast && !e->trunc);
        record_elided_expr(e, nontrivial);
      }
      return res;
    }

    switch (e->kind) {
      case ExprKind::int_lit:
      case ExprKind::float_lit:
      case ExprKind::bool_lit:
      case ExprKind::string_lit:
      case ExprKind::enum_value:
      case ExprKind::null_:
      case ExprKind::ct_value:
        return res;

      case ExprKind::ident: {
        if (e->constant && e->constant->expr) {
          return eval_expr(e->constant->expr, dom, false, in_loop);
        }
        int32_t sym = find_int_sym(e->text);
        if (sym >= 0 && (size_t)sym < dom.lo.size()) {
          LinForm lf = LinForm::make_sym(sym, 1);
          res.lo = std::max(res.lo, dom.lower_bound(lf));
          res.hi = std::min(res.hi, dom.upper_bound(lf));
          res.non_zero = dom.non_zero[(size_t)sym] != 0 || res.lo > 0 || res.hi < 0;
          res.lin = lf;
        }
        return res;
      }

      case ExprKind::field: {
        (void)eval_expr(e->lhs, dom, record_sites, in_loop);
        if (e->field_index == -2 && e->lhs && e->lhs->type) {
          std::optional<LinForm> clin;
          I128 clo = 0;
          I128 chi = slice_len_max(e->lhs, dom, &clin, &clo);
          res.lo = std::max<I128>(0, clo);
          res.hi = std::min<I128>((I128)INT64_MAX, chi);
          res.non_zero = res.lo > 0;
          res.lin = clin;
        }
        return res;
      }

      case ExprKind::index: {
        (void)eval_expr(e->lhs, dom, record_sites, in_loop);
        BoundVal idx = eval_expr(e->rhs, dom, record_sites, in_loop);
        std::optional<LinForm> len_lin;
        I128 len_lo = 0;
        (void)slice_len_max(e->lhs, dom, &len_lin, &len_lo);
        bool ge_zero = idx.lo >= 0;
        bool lt_len = false;
        if (idx.lin && len_lin) {
          if (auto diff = lin_add(*idx.lin, *len_lin, -1)) {
            lt_len = dom.upper_bound(*diff) <= -1;
          }
        }
        if (!lt_len && idx.hi < len_lo) lt_len = true;

        if (record_sites) {
          if (ge_zero && lt_len) {
            record_elided_expr(e, true);
          } else {
            std::string col = expr_short_text(e->lhs);
            std::string ix = expr_short_text(e->rhs);
            std::string len_s = (e->lhs && e->lhs->type && e->lhs->type->kind == TypeKind::array)
                                    ? std::to_string(e->lhs->type->length)
                                    : (col + ".count");
            record_retained(e->loc, "index bounds trap", "0 <= " + ix + " < " + len_s, in_loop);
          }
        }
        return res;
      }

      case ExprKind::slice: {
        (void)eval_expr(e->lhs, dom, record_sites, in_loop);
        if (!e->rhs) {
          if (record_sites) record_elided_expr(e, false);
          return res;
        }
        BoundVal lo_b = eval_expr(e->rhs, dom, record_sites, in_loop);
        BoundVal hi_b = eval_expr(e->third, dom, record_sites, in_loop);
        std::optional<LinForm> len_lin;
        I128 len_lo = 0;
        (void)slice_len_max(e->lhs, dom, &len_lin, &len_lo);

        bool lo_ge_0 = lo_b.lo >= 0;
        bool lo_le_hi = (lo_b.hi <= hi_b.lo);
        if (!lo_le_hi && lo_b.lin && hi_b.lin) {
          if (auto d = lin_add(*lo_b.lin, *hi_b.lin, -1)) lo_le_hi = dom.upper_bound(*d) <= 0;
        }
        bool hi_le_len = (hi_b.hi <= len_lo);
        if (!hi_le_len && hi_b.lin && len_lin) {
          if (auto d = lin_add(*hi_b.lin, *len_lin, -1)) hi_le_len = dom.upper_bound(*d) <= 0;
        }
        if (record_sites) {
          if (lo_ge_0 && lo_le_hi && hi_le_len) {
            record_elided_expr(e, true);
          } else {
            std::string col = expr_short_text(e->lhs);
            std::string ls = expr_short_text(e->rhs);
            std::string hs = expr_short_text(e->third);
            std::string len_s = (e->lhs && e->lhs->type && e->lhs->type->kind == TypeKind::array)
                                    ? std::to_string(e->lhs->type->length)
                                    : (col + ".count");
            record_retained(e->loc, "slice bounds trap", "0 <= " + ls + " <= " + hs + " <= " + len_s, in_loop);
          }
        }
        return res;
      }

      case ExprKind::unary: {
        BoundVal sub = eval_expr(e->lhs, dom, record_sites, in_loop);
        if (e->op == Tok::bang && e->trunc) {
          bool proved_some = (e->lhs && e->lhs->kind == ExprKind::some) || proc->prove;
          if (!proved_some && e->lhs && e->lhs->kind == ExprKind::ident && !e->lhs->constant) {
            int32_t tsym = find_opt_tag_sym(e->lhs->text);
            if (tsym >= 0 && (size_t)tsym < dom.lo.size() && dom.lo[(size_t)tsym] >= 1) proved_some = true;
          }
          if (record_sites) {
            if (proved_some) record_elided_expr(e, true);
            else record_retained(e->loc, "null optional unwrap trap", expr_short_text(e->lhs) + " != null", in_loop);
          }
          return res;
        }
        if (e->op == Tok::minus && base_int_type(e->type)) {
          auto [tlo, thi] = int_type_bounds(e->type);
          I128 neg_lo = -sub.hi;
          I128 neg_hi = -sub.lo;
          bool no_ovf = (neg_lo >= tlo && neg_hi <= thi);
          if (opts.wrapping) {
            if (record_sites) record_elided_expr(e, false);
            if (no_ovf) {
              res.lo = neg_lo;
              res.hi = neg_hi;
              if (sub.lin) res.lin = lin_scale(*sub.lin, -1);
            } else {
              res.may_wrap = true;
            }
          } else {
            if (record_sites) {
              if (no_ovf) record_elided_expr(e, true);
              else record_retained(e->loc, "unary '-' overflow trap", expr_short_text(e->lhs) + " != " + i128_str(tlo), in_loop);
            }
            res.lo = std::max(tlo, neg_lo);
            res.hi = std::min(thi, neg_hi);
            if (sub.lin) res.lin = lin_scale(*sub.lin, -1);
          }
        }
        return res;
      }

      case ExprKind::cast: {
        BoundVal sub = eval_expr(e->lhs, dom, record_sites, in_loop);
        Type to = e->type;
        Type from = e->lhs ? e->lhs->type : nullptr;
        if (e->trunc || from == to) {
          if (record_sites && ((e->own_effects & 2) || (e->own_effects & 4))) record_elided_expr(e, false);
          if (base_int_type(to) && base_int_type(from)) {
            auto [tlo, thi] = int_type_bounds(to);
            if (sub.lo >= tlo && sub.hi <= thi) {
              res.lo = sub.lo;
              res.hi = sub.hi;
              res.non_zero = sub.non_zero;
              res.lin = sub.lin;
            }
          }
          return res;
        }
        if (to && to->kind == TypeKind::enum_) {
          if (record_sites && (e->own_effects & 2)) {
            record_retained(e->loc, "enum cast range trap", "valid discriminant for " + std::string(type_name(to)), in_loop);
          }
          return res;
        }
        Type tb = base_int_type(to);
        Type fb = base_int_type(from);
        if (tb && fb) {
          auto [tlo, thi] = int_type_bounds(tb);
          bool widening = (fb->is_signed == tb->is_signed && fb->bits <= tb->bits) ||
                          (!fb->is_signed && tb->is_signed && fb->bits < tb->bits);
          if (widening) {
            if (record_sites) record_elided_expr(e, false);
            res.lo = sub.lo;
            res.hi = sub.hi;
            res.non_zero = sub.non_zero;
            res.lin = sub.lin;
            return res;
          }
          bool in_range = (sub.lo >= tlo && sub.hi <= thi);
          if (record_sites) {
            if (in_range) {
              record_elided_expr(e, true);
            } else {
              record_retained(e->loc, "integer cast range trap",
                              i128_str(tlo) + " <= " + expr_short_text(e->lhs) + " <= " + i128_str(thi), in_loop);
            }
          }
          res.lo = std::max(tlo, sub.lo);
          res.hi = std::min(thi, sub.hi);
          res.non_zero = sub.non_zero || res.lo > 0 || res.hi < 0;
          if (!opts.wrapping || in_range) res.lin = sub.lin;
          return res;
        }
        if (tb && from && is_float(from)) {
          if (record_sites) {
            auto [tlo, thi] = int_type_bounds(tb);
            record_retained(e->loc, "float-to-integer cast trap",
                            "finite value within [" + i128_str(tlo) + ", " + i128_str(thi) + "]", in_loop);
          }
        }
        return res;
      }

      case ExprKind::ifx: {
        (void)eval_expr(e->lhs, dom, record_sites, in_loop);
        RelDomain dt = dom, df = dom;
        refine_cond(e->lhs, true, dt);
        refine_cond(e->lhs, false, df);
        BoundVal vt = eval_expr(e->rhs, dt, record_sites, in_loop);
        BoundVal vf = eval_expr(e->third, df, record_sites, in_loop);
        if (dt.unreachable) return vf;
        if (df.unreachable) return vt;
        if (base_int_type(e->type)) {
          res.lo = std::min(vt.lo, vf.lo);
          res.hi = std::max(vt.hi, vf.hi);
          res.non_zero = vt.non_zero && vf.non_zero;
        }
        return res;
      }

      case ExprKind::or_else: {
        (void)eval_expr(e->lhs, dom, record_sites, in_loop);
        (void)eval_expr(e->rhs, dom, record_sites, in_loop);
        return res;
      }

      case ExprKind::try_:
      case ExprKind::sum:
      case ExprKind::some:
      case ExprKind::old_:
      case ExprKind::run:
        (void)eval_expr(e->lhs, dom, record_sites, in_loop);
        return res;

      case ExprKind::hole:
        return res;

      case ExprKind::struct_lit:
        for (const FieldInit &fi : e->fields) (void)eval_expr(fi.value, dom, record_sites, in_loop);
        return res;

      case ExprKind::array_lit:
        for (const Expr *a : e->args) (void)eval_expr(a, dom, record_sites, in_loop);
        return res;

      case ExprKind::binary: {
        if (e->op == Tok::andand || e->op == Tok::oror) {
          (void)eval_expr(e->lhs, dom, record_sites, in_loop);
          RelDomain dr = dom;
          refine_cond(e->lhs, e->op == Tok::andand, dr);
          (void)eval_expr(e->rhs, dr, record_sites, in_loop);
          return res;
        }
        BoundVal lb = eval_expr(e->lhs, dom, record_sites, in_loop);
        BoundVal rb = eval_expr(e->rhs, dom, record_sites, in_loop);
        Type ib = base_int_type(e->type);
        if (!ib) return res;
        auto [tlo, thi] = int_type_bounds(ib);

        if (e->op == Tok::plus || e->op == Tok::minus) {
          I128 sign = (e->op == Tok::plus) ? 1 : -1;
          std::optional<LinForm> comb;
          if (lb.lin && rb.lin) comb = lin_add(*lb.lin, *rb.lin, sign);
          I128 sum_lo = (e->op == Tok::plus) ? clamp_i128(lb.lo + rb.lo) : clamp_i128(lb.lo - rb.hi);
          I128 sum_hi = (e->op == Tok::plus) ? clamp_i128(lb.hi + rb.hi) : clamp_i128(lb.hi - rb.lo);
          if (comb) {
            sum_lo = std::max(sum_lo, dom.lower_bound(*comb));
            sum_hi = std::min(sum_hi, dom.upper_bound(*comb));
          }
          bool no_ovf = (sum_lo >= tlo && sum_hi <= thi);
          if (opts.wrapping) {
            if (record_sites) record_elided_expr(e, false);
            if (no_ovf) {
              res.lo = sum_lo;
              res.hi = sum_hi;
              res.non_zero = (res.lo > 0 || res.hi < 0);
              res.lin = comb;
            } else {
              res.may_wrap = true;
            }
          } else {
            if (record_sites) {
              if (no_ovf) {
                record_elided_expr(e, true);
              } else {
                std::string op_s = (e->op == Tok::plus) ? " + " : " - ";
                record_retained(e->loc, std::string("integer '") + (e->op == Tok::plus ? "+" : "-") + "' overflow trap",
                                i128_str(tlo) + " <= " + expr_short_text(e->lhs) + op_s + expr_short_text(e->rhs) + " <= " + i128_str(thi),
                                in_loop);
              }
            }
            res.lo = std::max(tlo, sum_lo);
            res.hi = std::min(thi, sum_hi);
            res.non_zero = (res.lo > 0 || res.hi < 0);
            res.lin = comb;
          }
          return res;
        }

        if (e->op == Tok::star) {
          bool safe_ends = lb.lo > I128_LO / 4 && lb.hi < I128_HI / 4 && rb.lo > I128_LO / 4 && rb.hi < I128_HI / 4;
          I128 prod_lo = I128_LO, prod_hi = I128_HI;
          // Use int256-safe check via double/bounds before multiplying in I128:
          auto safe_mul = [](I128 x, I128 y, I128 *out) -> bool {
            if (x == 0 || y == 0) { *out = 0; return true; }
            I128 ax = x < 0 ? -x : x;
            I128 ay = y < 0 ? -y : y;
            if (ax > I128_HI / ay) return false;
            *out = x * y;
            return true;
          };
          I128 p1, p2, p3, p4;
          if (safe_ends && safe_mul(lb.lo, rb.lo, &p1) && safe_mul(lb.lo, rb.hi, &p2) &&
              safe_mul(lb.hi, rb.lo, &p3) && safe_mul(lb.hi, rb.hi, &p4)) {
            prod_lo = std::min({p1, p2, p3, p4});
            prod_hi = std::max({p1, p2, p3, p4});
          }
          std::optional<LinForm> comb;
          if (lb.lin && lb.lin->is_const() && rb.lin) comb = lin_scale(*rb.lin, lb.lin->constant);
          else if (rb.lin && rb.lin->is_const() && lb.lin) comb = lin_scale(*lb.lin, rb.lin->constant);
          if (comb) {
            prod_lo = std::max(prod_lo, dom.lower_bound(*comb));
            prod_hi = std::min(prod_hi, dom.upper_bound(*comb));
          }
          bool no_ovf = (prod_lo >= tlo && prod_hi <= thi);
          if (opts.wrapping) {
            if (record_sites) record_elided_expr(e, false);
            if (no_ovf) {
              res.lo = prod_lo;
              res.hi = prod_hi;
              res.non_zero = (lb.non_zero && rb.non_zero);
              res.lin = comb;
            } else {
              res.may_wrap = true;
            }
          } else {
            if (record_sites) {
              if (no_ovf) {
                record_elided_expr(e, true);
              } else {
                record_retained(e->loc, "integer '*' overflow trap",
                                i128_str(tlo) + " <= " + expr_short_text(e->lhs) + " * " + expr_short_text(e->rhs) + " <= " + i128_str(thi),
                                in_loop);
              }
            }
            res.lo = std::max(tlo, prod_lo);
            res.hi = std::min(thi, prod_hi);
            res.non_zero = (res.lo > 0 || res.hi < 0);
            if (no_ovf) res.lin = comb;
          }
          return res;
        }

        if (e->op == Tok::slash || e->op == Tok::percent) {
          bool nz = rb.non_zero || rb.lo > 0 || rb.hi < 0;
          bool no_min_neg1 = !ib->is_signed || lb.lo > tlo || rb.lo > -1 || rb.hi < -1;
          bool proved_no_trap = (e->op == Tok::slash) ? (nz && no_min_neg1) : nz;
          // Note: in C11, signed INT_MIN % -1 is UB even though Coax defines it as 0;
          // only elide signed '%' in C codegen when `no_min_neg1` ALSO holds!
          bool proved_codegen = nz && no_min_neg1;
          if (record_sites) {
            if (proved_no_trap) {
              record_elided_expr(e, proved_codegen);
            } else {
              std::string r_s = expr_short_text(e->rhs);
              std::string need = r_s + " != 0";
              if (e->op == Tok::slash && ib->is_signed && !no_min_neg1)
                need += " && !(" + expr_short_text(e->lhs) + " == " + i128_str(tlo) + " && " + r_s + " == -1)";
              record_retained(e->loc, std::string("division/modulo '") + (e->op == Tok::slash ? "/" : "%") + "' trap",
                              need, in_loop);
            }
          }
          if (e->op == Tok::percent && rb.lo >= 1) {
            if (lb.lo >= 0) {
              res.lo = 0;
              res.hi = std::min(lb.hi, rb.hi - 1);
            } else {
              I128 mag = std::max(-lb.lo, lb.hi);
              res.lo = -std::min(mag, rb.hi - 1);
              res.hi = std::min(std::max<I128>(0, lb.hi), rb.hi - 1);
            }
          } else if (e->op == Tok::slash && rb.lo >= 1 && lb.lo >= 0) {
            res.lo = lb.lo / rb.hi;
            res.hi = lb.hi / rb.lo;
          }
          return res;
        }

        if (e->op == Tok::shl || e->op == Tok::shr) {
          I128 bits = ib->bits;
          bool sh_ok = (rb.lo >= 0 && rb.hi < bits);
          if (record_sites) {
            if (sh_ok) {
              record_elided_expr(e, true);
            } else {
              record_retained(e->loc, std::string("shift '") + (e->op == Tok::shl ? "<<" : ">>") + "' count trap",
                              "0 <= " + expr_short_text(e->rhs) + " < " + i128_str(bits), in_loop);
            }
          }
          if (sh_ok && e->op == Tok::shr && lb.lo >= 0) {
            res.lo = lb.lo >> (int)rb.hi;
            res.hi = lb.hi >> (int)rb.lo;
          } else if (sh_ok && e->op == Tok::shl && rb.lo == rb.hi) {
            int sh = (int)rb.lo;
            I128 mul = ((I128)1) << sh;
            if (lb.lo >= 0 && lb.hi <= thi / mul) {
              res.lo = lb.lo * mul;
              res.hi = lb.hi * mul;
              if (lb.lin) res.lin = lin_scale(*lb.lin, mul);
            }
          }
          return res;
        }

        if (e->op == Tok::amp) {
          if (rb.lo == rb.hi && rb.lo >= 0) {
            res.lo = 0;
            res.hi = (lb.lo >= 0) ? std::min(lb.hi, rb.lo) : rb.lo;
          } else if (lb.lo == lb.hi && lb.lo >= 0) {
            res.lo = 0;
            res.hi = (rb.lo >= 0) ? std::min(rb.hi, lb.lo) : lb.lo;
          } else if (lb.lo >= 0 && rb.lo >= 0) {
            res.lo = 0;
            res.hi = std::min(lb.hi, rb.hi);
          }
          return res;
        }
        if (e->op == Tok::pipe || e->op == Tok::caret) {
          if (lb.lo >= 0 && rb.lo >= 0) {
            res.lo = 0;
            I128 mx = std::max(lb.hi, rb.hi);
            I128 p2 = 1;
            while (p2 <= mx && p2 < (((I128)1) << 63)) p2 <<= 1;
            res.hi = std::min(thi, p2 - 1);
          }
          return res;
        }
        return res;
      }

      case ExprKind::call: {
        std::vector<BoundVal> arg_vals;
        arg_vals.reserve((size_t)e->args.count);
        for (const Expr *a : e->args) arg_vals.push_back(eval_expr(a, dom, record_sites, in_loop));

        if (e->byte_intrinsic != ByteIntrinsic::none) {
          if (e->byte_intrinsic == ByteIntrinsic::secure_zero) {
            if (record_sites) record_retained(e->loc, "secure_zero span trap", "valid non-null byte span", in_loop);
          } else {
            if (record_sites && (e->own_effects & 2)) record_elided_expr(e, false);
            if (e->byte_intrinsic == ByteIntrinsic::add_sat && arg_vals.size() == 2 && base_int_type(e->type)) {
              auto [tlo, thi] = int_type_bounds(e->type);
              res.lo = std::clamp(clamp_i128(arg_vals[0].lo + arg_vals[1].lo), tlo, thi);
              res.hi = std::clamp(clamp_i128(arg_vals[0].hi + arg_vals[1].hi), tlo, thi);
            } else if (e->byte_intrinsic == ByteIntrinsic::sub_sat && arg_vals.size() == 2 && base_int_type(e->type)) {
              auto [tlo, thi] = int_type_bounds(e->type);
              res.lo = std::clamp(clamp_i128(arg_vals[0].lo - arg_vals[1].hi), tlo, thi);
              res.hi = std::clamp(clamp_i128(arg_vals[0].hi - arg_vals[1].lo), tlo, thi);
            }
          }
          return res;
        }
        if (e->intrinsic != Intrinsic::none) {
          return res;
        }
        if (e->proc && record_sites) {
          check_call_site(e, arg_vals, dom, in_loop);
        }
        return res;
      }
    }
    return res;
  }

  // Substitute formal parameters of `callee` with `arg_vals` in a small expression `ce`.
  BoundVal eval_callee_expr(const ProcDecl *callee, const Expr *ce, const std::vector<BoundVal> &arg_vals,
                            const RelDomain &dom) const {
    BoundVal res;
    if (!ce || dom.unreachable) return res;
    if (Type b = base_int_type(ce->type)) {
      auto [tlo, thi] = int_type_bounds(b);
      res.lo = tlo;
      res.hi = thi;
    }
    if (auto c = const_int_value(ce)) {
      res.lo = *c;
      res.hi = *c;
      res.non_zero = (*c != 0);
      res.lin = LinForm::make_const(*c);
      return res;
    }
    if (ce->kind == ExprKind::ident && !ce->constant) {
      for (int32_t i = 0; i < callee->params.count && (size_t)i < arg_vals.size(); ++i) {
        if (callee->params[i].name.count == ce->text.count &&
            memcmp(callee->params[i].name.data, ce->text.data, (size_t)ce->text.count) == 0) {
          return arg_vals[(size_t)i];
        }
      }
      return res;
    }
    if (ce->kind == ExprKind::field && ce->field_index == -2 && ce->lhs && ce->lhs->kind == ExprKind::ident) {
      for (int32_t i = 0; i < callee->params.count && (size_t)i < e_arg_count(callee, arg_vals); ++i) {
        if (callee->params[i].name.count == ce->lhs->text.count &&
            memcmp(callee->params[i].name.data, ce->lhs->text.data, (size_t)ce->lhs->text.count) == 0) {
          // If caller passed an ident `s` or `s[..]`, look up its length!
          return res;
        }
      }
    }
    if (ce->kind == ExprKind::unary && ce->op == Tok::minus && base_int_type(ce->type)) {
      BoundVal sub = eval_callee_expr(callee, ce->lhs, arg_vals, dom);
      res.lo = -sub.hi;
      res.hi = -sub.lo;
      if (sub.lin) res.lin = lin_scale(*sub.lin, -1);
      return res;
    }
    if (ce->kind == ExprKind::cast && base_int_type(ce->type) && base_int_type(ce->lhs ? ce->lhs->type : nullptr)) {
      BoundVal sub = eval_callee_expr(callee, ce->lhs, arg_vals, dom);
      auto [tlo, thi] = int_type_bounds(ce->type);
      if (sub.lo >= tlo && sub.hi <= thi) {
        res.lo = sub.lo;
        res.hi = sub.hi;
        res.non_zero = sub.non_zero;
        res.lin = sub.lin;
      }
      return res;
    }
    if (ce->kind == ExprKind::binary && (ce->op == Tok::plus || ce->op == Tok::minus) && base_int_type(ce->type)) {
      BoundVal lb = eval_callee_expr(callee, ce->lhs, arg_vals, dom);
      BoundVal rb = eval_callee_expr(callee, ce->rhs, arg_vals, dom);
      I128 sign = (ce->op == Tok::plus) ? 1 : -1;
      if (lb.lin && rb.lin) res.lin = lin_add(*lb.lin, *rb.lin, sign);
      res.lo = (ce->op == Tok::plus) ? clamp_i128(lb.lo + rb.lo) : clamp_i128(lb.lo - rb.hi);
      res.hi = (ce->op == Tok::plus) ? clamp_i128(lb.hi + rb.hi) : clamp_i128(lb.hi - rb.lo);
      if (res.lin) {
        res.lo = std::max(res.lo, dom.lower_bound(*res.lin));
        res.hi = std::min(res.hi, dom.upper_bound(*res.lin));
      }
      return res;
    }
    return res;
  }

  static size_t e_arg_count(const ProcDecl *callee, const std::vector<BoundVal> &arg_vals) {
    return std::min((size_t)callee->params.count, arg_vals.size());
  }

  bool prove_callee_cond(const ProcDecl *callee, const Expr *cond, const Expr *call_expr,
                         const std::vector<BoundVal> &arg_vals, const RelDomain &dom) const {
    if (!cond) return true;
    if (cond->kind == ExprKind::bool_lit) return cond->int_value != 0;
    if (cond->kind == ExprKind::unary && cond->op == Tok::bang && !cond->trunc) {
      // Only prove !sub if sub is proved false
      return false;
    }
    if (cond->kind == ExprKind::binary && cond->op == Tok::andand) {
      return prove_callee_cond(callee, cond->lhs, call_expr, arg_vals, dom) &&
             prove_callee_cond(callee, cond->rhs, call_expr, arg_vals, dom);
    }
    if (cond->kind == ExprKind::binary && cond->op == Tok::oror) {
      return prove_callee_cond(callee, cond->lhs, call_expr, arg_vals, dom) ||
             prove_callee_cond(callee, cond->rhs, call_expr, arg_vals, dom);
    }
    if (cond->kind == ExprKind::binary &&
        (cond->op == Tok::lt || cond->op == Tok::le || cond->op == Tok::gt ||
         cond->op == Tok::ge || cond->op == Tok::eqeq || cond->op == Tok::noteq)) {
      auto eval_side = [&](const Expr *se) -> BoundVal {
        if (se && se->kind == ExprKind::field && se->field_index == -2 && se->lhs && se->lhs->kind == ExprKind::ident) {
          for (int32_t i = 0; i < callee->params.count && i < call_expr->args.count; ++i) {
            if (callee->params[i].name.count == se->lhs->text.count &&
                memcmp(callee->params[i].name.data, se->lhs->text.data, (size_t)se->lhs->text.count) == 0) {
              BoundVal bv;
              I128 clo = 0;
              bv.hi = slice_len_max(call_expr->args[i], dom, &bv.lin, &clo);
              bv.lo = clo;
              bv.non_zero = clo > 0;
              return bv;
            }
          }
        }
        return eval_callee_expr(callee, se, arg_vals, dom);
      };
      BoundVal lb = eval_side(cond->lhs);
      BoundVal rb = eval_side(cond->rhs);
      if (lb.lin && rb.lin) {
        if (auto diff = lin_add(*lb.lin, *rb.lin, -1)) {
          I128 d_lo = dom.lower_bound(*diff);
          I128 d_hi = dom.upper_bound(*diff);
          switch (cond->op) {
            case Tok::lt: return d_hi <= -1;
            case Tok::le: return d_hi <= 0;
            case Tok::gt: return d_lo >= 1;
            case Tok::ge: return d_lo >= 0;
            case Tok::eqeq: return d_lo == 0 && d_hi == 0;
            case Tok::noteq: return d_lo >= 1 || d_hi <= -1;
            default: break;
          }
        }
      }
      switch (cond->op) {
        case Tok::lt: return lb.hi < rb.lo;
        case Tok::le: return lb.hi <= rb.lo;
        case Tok::gt: return lb.lo > rb.hi;
        case Tok::ge: return lb.lo >= rb.hi;
        case Tok::eqeq: return lb.lo == lb.hi && rb.lo == rb.hi && lb.lo == rb.lo;
        case Tok::noteq: return lb.hi < rb.lo || lb.lo > rb.hi || (rb.lo == 0 && rb.hi == 0 && lb.non_zero);
        default: break;
      }
    }
    return false;
  }

  std::vector<BoundVal> entry_decreases_vals;

  void check_call_site(const Expr *e, const std::vector<BoundVal> &arg_vals, const RelDomain &dom, bool in_loop) {
    if (silent_trial) return;
    const ProcDecl *callee = e->proc;
    if (!callee || dom.unreachable) return;

    // 1. Check recursive / mutually-recursive #decreases obligation:
    auto it_c = plan.scc_rep.find(proc);
    auto it_q = plan.scc_rep.find(callee);
    bool same_scc = (proc == callee) || (it_c != plan.scc_rep.end() && it_q != plan.scc_rep.end() && it_c->second == it_q->second);
    if (same_scc && (proc->decreases.count > 0 || callee->decreases.count > 0)) {
      if (proc->decreases.count == 0 || callee->decreases.count != proc->decreases.count) {
        error_at(file->src, e->loc, "E0921",
                 "mutually recursive call from '" + to_std(proc->name) + "' to '" + to_std(callee->name) +
                     "' requires matching #decreases measure arity");
        ok = false;
      } else {
        const int32_t m_arity = callee->decreases.count;
        std::vector<BoundVal> next_vals((size_t)m_arity);
        bool all_nonneg = true;
        bool statically_neg = false;
        for (int32_t k = 0; k < m_arity; ++k) {
          next_vals[(size_t)k] = eval_callee_expr(callee, callee->decreases[k], arg_vals, dom);
          if (next_vals[(size_t)k].hi < 0) statically_neg = true;
          if (next_vals[(size_t)k].lo < 0) all_nonneg = false;
        }
        if (statically_neg) {
          error_at(file->src, e->loc, "E0921",
                   "recursive call to '" + to_std(callee->name) + "' has negative #decreases measure");
          ok = false;
        } else {
          auto [proved_lt, proved_ge] = check_lex_decrease(entry_decreases_vals, next_vals, dom);
          if (proved_ge) {
            error_at(file->src, e->loc, "E0921",
                     "recursive call to '" + to_std(callee->name) + "' does not decrease #decreases measure");
            ok = false;
          } else if (all_nonneg && proved_lt && entry_measures_nonneg) {
            plan.proved_call_decreases.insert(e);
          } else if (enforce_no_traps) {
            error_at(file->src, e->loc, "E0921",
                     "unproved #decreases decrease or non-negativity on recursive call to '" + to_std(callee->name) + "'");
            ok = false;
          }
        }
      }
    }

    // 2. Check #no_traps / #total callee trap-freedom & #requires discharge:
    bool callee_trap_free = callee->no_traps || callee->total || callee->pure_decl ||
                            (callee->effect_present && !callee->foreign && (te_declared_effects(callee) & 8u) == 0);
    if (!callee_trap_free) {
      record_retained(e->loc, "call to non-#no_traps procedure '" + to_std(callee->name) + "'",
                      "mark '" + to_std(callee->name) + "' #no_traps or #total", in_loop);
    } else {
      // Check callee #requires preconditions!
      for (const ContractClause &c : callee->contracts) {
        if (c.ensures) continue;
        if (!prove_callee_cond(callee, c.expr, e, arg_vals, dom)) {
          record_retained(e->loc, "callee #requires precondition trap on '" + to_std(callee->name) + "'",
                          "precondition at line " + std::to_string(c.loc.line), in_loop);
        }
      }
    }
  }

  // Returns {proved_strictly_less, proved_greater_or_equal}
  std::pair<bool, bool> check_lex_decrease(const std::vector<BoundVal> &entry_v, const std::vector<BoundVal> &next_v,
                                           const RelDomain &dom) const {
    if (entry_v.empty() || entry_v.size() != next_v.size()) return {false, false};
    bool prefix_eq = true;
    for (size_t k = 0; k < entry_v.size(); ++k) {
      I128 d_lo = I128_LO, d_hi = I128_HI; // next - entry
      if (next_v[k].lin && entry_v[k].lin) {
        if (auto diff = lin_add(*next_v[k].lin, *entry_v[k].lin, -1)) {
          d_lo = dom.lower_bound(*diff);
          d_hi = dom.upper_bound(*diff);
        }
      }
      d_lo = std::max(d_lo, clamp_i128(next_v[k].lo - entry_v[k].hi));
      d_hi = std::min(d_hi, clamp_i128(next_v[k].hi - entry_v[k].lo));

      if (prefix_eq && d_hi <= -1) return {true, false};
      if (prefix_eq && d_lo >= 1) return {false, true};
      if (d_lo == 0 && d_hi == 0) {
        // Component k is equal; inspect k + 1!
        continue;
      }
      prefix_eq = false;
      break;
    }
    if (prefix_eq) return {false, true}; // all components proved equal!
    return {false, false};
  }

  void refine_cond(const Expr *cond, bool truth, RelDomain &dom, int depth = 0) {
    if (!cond || dom.unreachable || depth > 32) return;
    if (cond->kind == ExprKind::bool_lit) {
      bool b = cond->int_value != 0;
      if (b != truth) dom.unreachable = true;
      return;
    }
    if (cond->kind == ExprKind::unary && cond->op == Tok::bang && !cond->trunc) {
      refine_cond(cond->lhs, !truth, dom, depth + 1);
      return;
    }
    if (cond->kind == ExprKind::binary && (cond->op == Tok::eqeq || cond->op == Tok::noteq) && cond->lhs && cond->rhs) {
      const Expr *id_side = nullptr;
      bool other_null = false;
      if (cond->lhs->kind == ExprKind::ident && cond->rhs->kind == ExprKind::null_) { id_side = cond->lhs; other_null = true; }
      else if (cond->rhs->kind == ExprKind::ident && cond->lhs->kind == ExprKind::null_) { id_side = cond->rhs; other_null = true; }
      if (other_null && id_side && !id_side->constant) {
        int32_t tsym = find_opt_tag_sym(id_side->text);
        if (tsym >= 0) {
          bool eq_null = (cond->op == Tok::eqeq) == truth;
          dom.tighten_sym(tsym, eq_null ? 0 : 1, eq_null ? 0 : 1);
          return;
        }
      }
    }
    if (cond->kind == ExprKind::binary && cond->op == Tok::andand) {
      if (truth) {
        refine_cond(cond->lhs, true, dom, depth + 1);
        refine_cond(cond->rhs, true, dom, depth + 1);
      } else {
        RelDomain d1 = dom, d2 = dom;
        refine_cond(cond->lhs, false, d1, depth + 1);
        refine_cond(cond->lhs, true, d2, depth + 1);
        refine_cond(cond->rhs, false, d2, depth + 1);
        dom = RelDomain::join(d1, d2);
        dom.ensure_size(syms);
      }
      return;
    }
    if (cond->kind == ExprKind::binary && cond->op == Tok::oror) {
      if (!truth) {
        refine_cond(cond->lhs, false, dom, depth + 1);
        refine_cond(cond->rhs, false, dom, depth + 1);
      } else {
        RelDomain d1 = dom, d2 = dom;
        refine_cond(cond->lhs, true, d1, depth + 1);
        refine_cond(cond->lhs, false, d2, depth + 1);
        refine_cond(cond->rhs, true, d2, depth + 1);
        dom = RelDomain::join(d1, d2);
        dom.ensure_size(syms);
      }
      return;
    }
    if (cond->kind == ExprKind::binary && cond->lhs && base_int_type(cond->lhs->type)) {
      Tok op = cond->op;
      if (!truth) {
        switch (op) {
          case Tok::lt: op = Tok::ge; break;
          case Tok::le: op = Tok::gt; break;
          case Tok::gt: op = Tok::le; break;
          case Tok::ge: op = Tok::lt; break;
          case Tok::eqeq: op = Tok::noteq; break;
          case Tok::noteq: op = Tok::eqeq; break;
          default: return;
        }
      }
      BoundVal lb = eval_expr(cond->lhs, dom, false, false);
      BoundVal rb = eval_expr(cond->rhs, dom, false, false);
      if (lb.lin && rb.lin) {
        if (auto diff = lin_add(*lb.lin, *rb.lin, -1)) {
          switch (op) {
            case Tok::lt: {
              // lb - rb <= -1  <=>  lb - rb + 1 <= 0
              LinForm f = *diff;
              f.constant = clamp_i128(f.constant + 1);
              dom.add_lin_leq_zero(f);
              return;
            }
            case Tok::le:
              dom.add_lin_leq_zero(*diff);
              return;
            case Tok::gt:
              if (auto neg = lin_scale(*diff, -1)) {
                neg->constant = clamp_i128(neg->constant + 1);
                dom.add_lin_leq_zero(*neg);
              }
              return;
            case Tok::ge:
              if (auto neg = lin_scale(*diff, -1)) dom.add_lin_leq_zero(*neg);
              return;
            case Tok::eqeq:
              dom.add_lin_eq_zero(*diff);
              return;
            case Tok::noteq: {
              I128 d_lo = dom.lower_bound(*diff);
              I128 d_hi = dom.upper_bound(*diff);
              if (d_lo == 0 && d_hi == 0) {
                dom.unreachable = true;
                return;
              }
              if (d_lo >= 0) {
                // diff >= 0 and diff != 0  =>  diff >= 1  <=>  -diff + 1 <= 0
                if (auto neg = lin_scale(*diff, -1)) {
                  neg->constant = clamp_i128(neg->constant + 1);
                  dom.add_lin_leq_zero(*neg);
                  return;
                }
              }
              if (d_hi <= 0) {
                // diff <= 0 and diff != 0  =>  diff <= -1  <=>  diff + 1 <= 0
                LinForm f = *diff;
                f.constant = clamp_i128(f.constant + 1);
                dom.add_lin_leq_zero(f);
                return;
              }
              if (rb.lin->is_const() && rb.lin->constant == 0 && lb.lin->terms.size() == 1 &&
                  lb.lin->constant == 0 && lb.lin->terms[0].coeff == 1) {
                dom.mark_non_zero(lb.lin->terms[0].sym);
                return;
              }
              if (lb.lin->is_const() && lb.lin->constant == 0 && rb.lin->terms.size() == 1 &&
                  rb.lin->constant == 0 && rb.lin->terms[0].coeff == 1) {
                dom.mark_non_zero(rb.lin->terms[0].sym);
                return;
              }
              return;
            }
            default: break;
          }
        }
      }
      // Fallback interval tightening when one side is a symbol and the other has an interval (e.g. bitmask/mod):
      if (lb.lin && lb.lin->constant == 0 && lb.lin->terms.size() == 1 && lb.lin->terms[0].coeff == 1) {
        int32_t s = lb.lin->terms[0].sym;
        switch (op) {
          case Tok::lt: dom.tighten_sym(s, I128_LO, rb.hi - 1); break;
          case Tok::le: dom.tighten_sym(s, I128_LO, rb.hi); break;
          case Tok::gt: dom.tighten_sym(s, rb.lo + 1, I128_HI); break;
          case Tok::ge: dom.tighten_sym(s, rb.lo, I128_HI); break;
          case Tok::eqeq: dom.tighten_sym(s, rb.lo, rb.hi); break;
          case Tok::noteq:
            if (rb.lo == 0 && rb.hi == 0) dom.mark_non_zero(s);
            break;
          default: break;
        }
      } else if (rb.lin && rb.lin->constant == 0 && rb.lin->terms.size() == 1 && rb.lin->terms[0].coeff == 1) {
        int32_t s = rb.lin->terms[0].sym;
        switch (op) {
          case Tok::lt: dom.tighten_sym(s, lb.lo + 1, I128_HI); break;
          case Tok::le: dom.tighten_sym(s, lb.lo, I128_HI); break;
          case Tok::gt: dom.tighten_sym(s, I128_LO, lb.hi - 1); break;
          case Tok::ge: dom.tighten_sym(s, I128_LO, lb.hi); break;
          case Tok::eqeq: dom.tighten_sym(s, lb.lo, lb.hi); break;
          case Tok::noteq:
            if (lb.lo == 0 && lb.hi == 0) dom.mark_non_zero(s);
            break;
          default: break;
        }
      }
    }
  }

  bool entry_measures_nonneg = true;

  void havoc_loop_vars_with_candidates(const LoopModScan &mscan, const std::unordered_set<int32_t> *allow_mono,
                                       RelDomain &dom) {
    for (const auto &[nm, dir] : mscan.var_dir) {
      Str sname{nm.c_str(), (int32_t)nm.size()};
      int32_t isym = find_int_sym(sname);
      if (isym >= 0 && (size_t)isym < dom.lo.size()) {
        I128 old_lo = dom.lo[(size_t)isym];
        I128 old_hi = dom.hi[(size_t)isym];
        dom.havoc_sym(isym, syms[(size_t)isym]);
        bool keep_mono = !opts.wrapping || (allow_mono && allow_mono->count(isym));
        if (keep_mono && dir == ModDir::non_decreasing) {
          dom.tighten_sym(isym, old_lo, I128_HI);
        } else if (keep_mono && dir == ModDir::non_increasing) {
          dom.tighten_sym(isym, I128_LO, old_hi);
        }
      }
      int32_t csym = find_count_sym(sname);
      if (csym >= 0 && (size_t)csym < dom.lo.size()) {
        dom.havoc_sym(csym, syms[(size_t)csym]);
      }
      int32_t osym = find_opt_tag_sym(sname);
      if (osym >= 0 && (size_t)osym < dom.lo.size()) {
        dom.havoc_sym(osym, syms[(size_t)osym]);
      }
    }
    dom.propagate();
  }

  void havoc_loop_vars(const Stmt *body, RelDomain &dom) {
    LoopModScan mscan;
    std::unordered_set<std::string> shadow;
    mscan.walk(body, shadow);
    havoc_loop_vars_with_candidates(mscan, nullptr, dom);
  }

  void havoc_while_vars(const Expr *cond, const Stmt *body, RelDomain &dom) {
    LoopModScan mscan;
    std::unordered_set<std::string> shadow;
    mscan.walk(body, shadow);
    if (!opts.wrapping || silent_trial) {
      havoc_loop_vars_with_candidates(mscan, nullptr, dom);
      return;
    }
    std::unordered_set<int32_t> cand_syms;
    for (const auto &[nm, dir] : mscan.var_dir) {
      if (dir == ModDir::non_decreasing || dir == ModDir::non_increasing) {
        int32_t isym = find_int_sym(Str{nm.c_str(), (int32_t)nm.size()});
        if (isym >= 0) cand_syms.insert(isym);
      }
    }
    for (int attempt = 0; attempt < 2 && !cand_syms.empty(); ++attempt) {
      RelDomain dom_cand = dom;
      havoc_loop_vars_with_candidates(mscan, &cand_syms, dom_cand);
      RelDomain trial_body = dom_cand;
      refine_cond(cond, true, trial_body);

      const size_t orig_syms_n = syms.size();
      auto saved_scopes = scopes;
      silent_trial = true;
      wrapped_syms.clear();
      continue_sinks.push_back(nullptr);
      analyze_stmt(body, trial_body, true);
      continue_sinks.pop_back();
      silent_trial = false;
      scopes = std::move(saved_scopes);
      syms.resize(orig_syms_n);

      bool any_hit = false;
      for (int32_t w : wrapped_syms) {
        if (cand_syms.erase(w)) any_hit = true;
      }
      if (!any_hit) {
        dom = std::move(dom_cand);
        dom.ensure_size(syms);
        return;
      }
    }
    havoc_loop_vars_with_candidates(mscan, nullptr, dom);
  }

  void analyze_stmt(const Stmt *s, RelDomain &dom, bool in_loop) {
    if (!s || dom.unreachable) return;
    switch (s->kind) {
      case StmtKind::block: {
        scopes.emplace_back();
        std::vector<const Stmt *> defers;
        for (const Stmt *c : s->body) {
          if (!c) continue;
          if (c->kind == StmtKind::defer) {
            defers.push_back(c->then_);
          } else {
            analyze_stmt(c, dom, in_loop);
          }
        }
        if (!dom.unreachable) {
          for (size_t i = defers.size(); i-- > 0;) analyze_stmt(defers[i], dom, in_loop);
        }
        pop_scope(dom);
        return;
      }

      case StmtKind::expr:
        (void)eval_expr(s->expr, dom, true, in_loop);
        return;

      case StmtKind::var: {
        BoundVal init_v;
        bool has_init = (s->expr != nullptr && !s->uninit);
        if (has_init) {
          init_v = eval_expr(s->expr, dom, true, in_loop);
        }
        declare_binding(s->name, s->type, &dom);
        if (s->uninit) {
          if (enforce_no_traps && s->type && (is_sum(s->type) || s->type->kind == TypeKind::enum_)) {
            record_retained(s->loc, "uninitialized '= ---' tag trap", "initialized sum/enum value", in_loop);
          }
          return;
        }
        int32_t sym = find_int_sym(s->name);
        if (sym >= 0) {
          if (has_init && s->expr->kind == ExprKind::ifx) {
            RelDomain dt = dom, df = dom;
            refine_cond(s->expr->lhs, true, dt);
            refine_cond(s->expr->lhs, false, df);
            BoundVal vt = eval_expr(s->expr->rhs, dt, false, in_loop);
            BoundVal vf = eval_expr(s->expr->third, df, false, in_loop);
            dt.assign_sym(sym, syms[(size_t)sym], vt);
            df.assign_sym(sym, syms[(size_t)sym], vf);
            dom = RelDomain::join(dt, df);
            dom.ensure_size(syms);
          } else if (has_init) {
            dom.assign_sym(sym, syms[(size_t)sym], init_v);
          } else {
            BoundVal zv;
            zv.lo = 0; zv.hi = 0; zv.non_zero = false; zv.lin = LinForm::make_const(0);
            dom.assign_sym(sym, syms[(size_t)sym], zv);
          }
        } else if (s->type && (s->type->kind == TypeKind::view || s->type->kind == TypeKind::string_)) {
          int32_t csym = find_count_sym(s->name);
          if (csym >= 0) {
            if (!has_init) {
              BoundVal zv;
              zv.lo = 0; zv.hi = 0; zv.non_zero = false; zv.lin = LinForm::make_const(0);
              dom.assign_sym(csym, syms[(size_t)csym], zv);
            } else if (s->expr->kind == ExprKind::slice && s->expr->lhs) {
              if (!s->expr->rhs) {
                BoundVal lv;
                I128 clo = 0;
                lv.hi = slice_len_max(s->expr->lhs, dom, &lv.lin, &clo);
                lv.lo = clo;
                lv.non_zero = clo > 0;
                dom.assign_sym(csym, syms[(size_t)csym], lv);
              } else {
                BoundVal lo_b = eval_expr(s->expr->rhs, dom, false, in_loop);
                BoundVal hi_b = eval_expr(s->expr->third, dom, false, in_loop);
                BoundVal lv;
                lv.lo = std::max<I128>(0, hi_b.lo - lo_b.hi);
                lv.hi = std::max<I128>(0, hi_b.hi - lo_b.lo);
                if (hi_b.lin && lo_b.lin) lv.lin = lin_add(*hi_b.lin, *lo_b.lin, -1);
                dom.assign_sym(csym, syms[(size_t)csym], lv);
              }
            }
          }
        } else if (s->type && s->type->kind == TypeKind::optional) {
          int32_t osym = find_opt_tag_sym(s->name);
          if (osym >= 0) {
            if (!has_init || s->expr->kind == ExprKind::null_) dom.tighten_sym(osym, 0, 0);
            else if (s->expr->kind == ExprKind::some) dom.tighten_sym(osym, 1, 1);
          }
        }
        return;
      }

      case StmtKind::assign: {
        if (s->op == Tok::equal) {
          (void)eval_expr(s->target, dom, true, in_loop);
          BoundVal rv = eval_expr(s->expr, dom, true, in_loop);
          if (s->target && s->target->kind == ExprKind::ident && !s->target->constant) {
            int32_t sym = find_int_sym(s->target->text);
            if (sym >= 0) {
              if (silent_trial && rv.may_wrap) wrapped_syms.insert(sym);
              if (s->expr && s->expr->kind == ExprKind::ifx) {
                RelDomain dt = dom, df = dom;
                refine_cond(s->expr->lhs, true, dt);
                refine_cond(s->expr->lhs, false, df);
                BoundVal vt = eval_expr(s->expr->rhs, dt, false, in_loop);
                BoundVal vf = eval_expr(s->expr->third, df, false, in_loop);
                if (silent_trial && (vt.may_wrap || vf.may_wrap)) wrapped_syms.insert(sym);
                dt.assign_sym(sym, syms[(size_t)sym], vt);
                df.assign_sym(sym, syms[(size_t)sym], vf);
                dom = RelDomain::join(dt, df);
                dom.ensure_size(syms);
              } else {
                dom.assign_sym(sym, syms[(size_t)sym], rv);
              }
            }
            int32_t csym = find_count_sym(s->target->text);
            if (csym >= 0) dom.havoc_sym(csym, syms[(size_t)csym]);
            int32_t osym = find_opt_tag_sym(s->target->text);
            if (osym >= 0) {
              dom.havoc_sym(osym, syms[(size_t)osym]);
              if (s->expr && s->expr->kind == ExprKind::null_) dom.tighten_sym(osym, 0, 0);
              else if (s->expr && s->expr->kind == ExprKind::some) dom.tighten_sym(osym, 1, 1);
            }
          }
          return;
        }
        // Compound assignment: target op= expr
        BoundVal lv = eval_expr(s->target, dom, true, in_loop);
        BoundVal rv = eval_expr(s->expr, dom, true, in_loop);
        Tok bop = assign_binop(s->op);
        Type ib = s->target ? base_int_type(s->target->type) : nullptr;
        BoundVal next_v = lv;
        if (ib && bop != Tok::eof) {
          auto [tlo, thi] = int_type_bounds(ib);
          Expr synth{};
          synth.kind = ExprKind::binary;
          synth.loc = s->loc;
          synth.type = s->target->type;
          synth.op = bop;
          synth.lhs = s->target;
          synth.rhs = s->expr;
          synth.own_effects = s->own_effects;
          // Evaluate arithmetic trap check without re-recording target/rhs child traps!
          if (bop == Tok::plus || bop == Tok::minus) {
            I128 sign = (bop == Tok::plus) ? 1 : -1;
            std::optional<LinForm> comb;
            if (lv.lin && rv.lin) comb = lin_add(*lv.lin, *rv.lin, sign);
            I128 sum_lo = (bop == Tok::plus) ? clamp_i128(lv.lo + rv.lo) : clamp_i128(lv.lo - rv.hi);
            I128 sum_hi = (bop == Tok::plus) ? clamp_i128(lv.hi + rv.hi) : clamp_i128(lv.hi - rv.lo);
            if (comb) {
              sum_lo = std::max(sum_lo, dom.lower_bound(*comb));
              sum_hi = std::min(sum_hi, dom.upper_bound(*comb));
            }
            bool no_ovf = (sum_lo >= tlo && sum_hi <= thi);
            if (opts.wrapping) {
              if (!silent_trial) plan.no_trap_assigns.insert(s);
              if (no_ovf) { next_v.lo = sum_lo; next_v.hi = sum_hi; next_v.lin = comb; }
              else { next_v.lo = tlo; next_v.hi = thi; next_v.may_wrap = true; next_v.lin = std::nullopt; }
            } else {
              if (no_ovf) {
                if (!silent_trial) {
                  plan.no_trap_assigns.insert(s);
                  if (plan.elided_assigns.insert(s).second) plan.summaries[proc].elided_count++;
                }
              } else {
                std::string op_s = (bop == Tok::plus) ? " + " : " - ";
                record_retained(s->loc, std::string("compound '") + (bop == Tok::plus ? "+=" : "-=") + "' overflow trap",
                                i128_str(tlo) + " <= " + expr_short_text(s->target) + op_s + expr_short_text(s->expr) + " <= " + i128_str(thi),
                                in_loop);
              }
              next_v.lo = std::max(tlo, sum_lo);
              next_v.hi = std::min(thi, sum_hi);
              next_v.lin = comb;
            }
          } else if (bop == Tok::star) {
            auto safe_mul = [](I128 x, I128 y, I128 *out) -> bool {
              if (x == 0 || y == 0) { *out = 0; return true; }
              I128 ax = x < 0 ? -x : x;
              I128 ay = y < 0 ? -y : y;
              if (ax > I128_HI / ay) return false;
              *out = x * y;
              return true;
            };
            I128 prod_lo = I128_LO, prod_hi = I128_HI, p1, p2, p3, p4;
            if (lv.lo > I128_LO / 4 && lv.hi < I128_HI / 4 && rv.lo > I128_LO / 4 && rv.hi < I128_HI / 4 &&
                safe_mul(lv.lo, rv.lo, &p1) && safe_mul(lv.lo, rv.hi, &p2) &&
                safe_mul(lv.hi, rv.lo, &p3) && safe_mul(lv.hi, rv.hi, &p4)) {
              prod_lo = std::min({p1, p2, p3, p4});
              prod_hi = std::max({p1, p2, p3, p4});
            }
            bool no_ovf = (prod_lo >= tlo && prod_hi <= thi);
            if (opts.wrapping) {
              if (!silent_trial) plan.no_trap_assigns.insert(s);
              if (!no_ovf) next_v.may_wrap = true;
            } else if (no_ovf) {
              if (!silent_trial) {
                plan.no_trap_assigns.insert(s);
                if (plan.elided_assigns.insert(s).second) plan.summaries[proc].elided_count++;
              }
            } else {
              record_retained(s->loc, "compound '*=' overflow trap",
                              i128_str(tlo) + " <= " + expr_short_text(s->target) + " * " + expr_short_text(s->expr) + " <= " + i128_str(thi),
                              in_loop);
            }
            next_v.lo = std::max(tlo, prod_lo);
            next_v.hi = std::min(thi, prod_hi);
            next_v.lin = std::nullopt;
          } else if (bop == Tok::slash || bop == Tok::percent) {
            bool nz = rv.non_zero || rv.lo > 0 || rv.hi < 0;
            bool no_min_neg1 = !ib->is_signed || lv.lo > tlo || rv.lo > -1 || rv.hi < -1;
            bool proved_no_trap = (bop == Tok::slash) ? (nz && no_min_neg1) : nz;
            bool proved_codegen = nz && no_min_neg1;
            if (proved_no_trap) {
              if (!silent_trial) {
                plan.no_trap_assigns.insert(s);
                if (proved_codegen && plan.elided_assigns.insert(s).second) plan.summaries[proc].elided_count++;
              }
            } else {
              record_retained(s->loc, std::string("compound '") + (bop == Tok::slash ? "/=" : "%=") + "' trap",
                              expr_short_text(s->expr) + " != 0", in_loop);
            }
            next_v = {tlo, thi, false, false, std::nullopt};
            if (bop == Tok::slash && rv.lo >= 1 && lv.lo >= 0) {
              next_v.lo = lv.lo / rv.hi;
              next_v.hi = lv.hi / rv.lo;
            }
          } else if (bop == Tok::shl || bop == Tok::shr) {
            bool sh_ok = (rv.lo >= 0 && rv.hi < ib->bits);
            if (sh_ok) {
              if (!silent_trial) {
                plan.no_trap_assigns.insert(s);
                if (plan.elided_assigns.insert(s).second) plan.summaries[proc].elided_count++;
              }
            } else {
              record_retained(s->loc, std::string("compound '") + (bop == Tok::shl ? "<<=" : ">>=") + "' shift trap",
                              "0 <= " + expr_short_text(s->expr) + " < " + std::to_string(ib->bits), in_loop);
            }
            next_v = {tlo, thi, false, !sh_ok || bop == Tok::shl, std::nullopt};
            if (sh_ok && bop == Tok::shr && lv.lo >= 0) {
              next_v.lo = lv.lo >> (int)rv.hi;
              next_v.hi = lv.hi >> (int)rv.lo;
            }
          } else {
            if (!silent_trial) plan.no_trap_assigns.insert(s);
            next_v = {tlo, thi, false, false, std::nullopt};
          }
        }
        if (s->target && s->target->kind == ExprKind::ident && !s->target->constant) {
          int32_t sym = find_int_sym(s->target->text);
          if (sym >= 0) {
            if (silent_trial && next_v.may_wrap) wrapped_syms.insert(sym);
            dom.assign_sym(sym, syms[(size_t)sym], next_v);
          }
        }
        return;
      }

      case StmtKind::ret:
        if (s->expr) (void)eval_expr(s->expr, dom, true, in_loop);
        dom.unreachable = true;
        return;

      case StmtKind::break_:
        dom.unreachable = true;
        return;

      case StmtKind::continue_:
        if (!continue_sinks.empty() && continue_sinks.back()) {
          continue_sinks.back()->push_back(dom);
        }
        dom.unreachable = true;
        return;

      case StmtKind::defer:
        return;

      case StmtKind::assert_: {
        (void)eval_expr(s->expr, dom, true, in_loop);
        RelDomain df = dom;
        refine_cond(s->expr, false, df);
        if (df.unreachable) {
          if (!silent_trial) plan.proved_asserts.insert(s);
        } else {
          record_retained(s->loc, "#assert trap", "assertion at line " + std::to_string(s->loc.line), in_loop);
        }
        refine_cond(s->expr, true, dom);
        return;
      }

      case StmtKind::if_: {
        (void)eval_expr(s->expr, dom, true, in_loop);
        RelDomain dt = dom, df = dom;
        refine_cond(s->expr, true, dt);
        refine_cond(s->expr, false, df);
        analyze_stmt(s->then_, dt, in_loop);
        if (s->else_) analyze_stmt(s->else_, df, in_loop);
        dom = RelDomain::join(dt, df);
        dom.ensure_size(syms);
        return;
      }

      case StmtKind::switch_: {
        BoundVal sv = eval_expr(s->expr, dom, true, in_loop);
        RelDomain joined;
        joined.unreachable = true;
        bool int_sw = s->expr && base_int_type(s->expr->type) != nullptr;
        RelDomain rem = dom;
        for (const SwitchCase *arm : s->cases) {
          RelDomain da = dom;
          if (int_sw && sv.lin) {
            LinForm eq = *sv.lin;
            eq.constant = clamp_i128(eq.constant - (I128)(int64_t)arm->tag_value);
            da.add_lin_eq_zero(eq);
          }
          scopes.emplace_back();
          if (arm->binding) declare_binding(arm->binding->name, arm->binding->type, &da);
          analyze_stmt(arm->body, da, in_loop);
          pop_scope(da);
          joined = RelDomain::join(joined, da);
        }
        (void)rem;
        dom = joined;
        dom.ensure_size(syms);
        return;
      }

      case StmtKind::for_range: {
        BoundVal lo_b = eval_expr(s->expr, dom, true, in_loop);
        BoundVal hi_b = eval_expr(s->expr2, dom, true, in_loop);

        LoopModScan mscan;
        std::unordered_set<std::string> shadow;
        mscan.walk(s->then_, shadow);
        std::string idx_nm = to_std(s->name);
        bool idx_mutated = mscan.var_dir.count(idx_nm) != 0;

        auto expr_uses_mutated = [&](const Expr *be) {
          bool hit = false;
          std::function<void(const Expr *)> walk = [&](const Expr *x) {
            if (!x || hit) return;
            if (x->kind == ExprKind::ident && !x->constant) {
              if (mscan.var_dir.count(to_std(x->text))) hit = true;
            }
            walk(x->lhs); walk(x->rhs); walk(x->third);
            for (const Expr *a : x->args) walk(a);
          };
          walk(be);
          return hit;
        };
        bool lo_stable = !expr_uses_mutated(s->expr);
        bool hi_stable = !expr_uses_mutated(s->expr2);

        RelDomain dom_zero = dom;
        if (lo_b.lin && hi_b.lin) {
          if (auto ge = lin_add(*hi_b.lin, *lo_b.lin, -1)) dom_zero.add_lin_leq_zero(*ge); // hi <= lo
        }

        RelDomain dom_body = dom;
        havoc_loop_vars(s->then_, dom_body);
        scopes.emplace_back();
        declare_binding(s->name, s->type, &dom_body);
        int32_t isym = find_int_sym(s->name);
        if (isym >= 0 && !idx_mutated) {
          if (lo_stable) {
            dom_body.tighten_sym(isym, lo_b.lo, I128_HI);
            if (lo_b.lin) {
              if (auto d = lin_add(*lo_b.lin, LinForm::make_sym(isym, 1), -1)) dom_body.add_lin_leq_zero(*d);
            }
          }
          if (hi_stable) {
            if (hi_b.hi < I128_HI) dom_body.tighten_sym(isym, I128_LO, hi_b.hi - 1);
            if (hi_b.lin) {
              if (auto d = lin_add(LinForm::make_sym(isym, 1), *hi_b.lin, -1)) {
                d->constant = clamp_i128(d->constant + 1);
                dom_body.add_lin_leq_zero(*d); // i - hi + 1 <= 0
              }
            }
          }
        }
        continue_sinks.push_back(nullptr);
        for (const ContractClause &inv : s->invariants) {
          (void)eval_expr(inv.expr, dom_body, true, true);
          refine_cond(inv.expr, true, dom_body);
        }
        if (!silent_trial && s->invariants.count > 0) {
          if (proc->prove) plan.proved_loop_invariants.insert(s);
          else record_retained(s->invariants[0].loc, "loop #invariant trap", "invariant on 'for' loop", true);
        }
        analyze_stmt(s->then_, dom_body, true);
        continue_sinks.pop_back();
        pop_scope(dom_body);

        RelDomain dom_after = dom;
        havoc_loop_vars(s->then_, dom_after);
        dom = RelDomain::join(dom_zero, dom_after);
        dom.ensure_size(syms);
        return;
      }

      case StmtKind::for_each: {
        (void)eval_expr(s->expr, dom, true, in_loop);
        LoopModScan mscan;
        std::unordered_set<std::string> shadow;
        mscan.walk(s->then_, shadow);
        bool col_stable = !(s->expr && s->expr->kind == ExprKind::ident && mscan.var_dir.count(to_std(s->expr->text)));
        bool idx_stable = s->name2.count == 0 || !mscan.var_dir.count(to_std(s->name2));

        RelDomain dom_body = dom;
        havoc_loop_vars(s->then_, dom_body);
        scopes.emplace_back();
        declare_binding(s->name, s->type, &dom_body);
        if (s->name2.count > 0) {
          declare_binding(s->name2, &T_S64, &dom_body);
          int32_t isym = find_int_sym(s->name2);
          if (isym >= 0 && idx_stable) {
            dom_body.tighten_sym(isym, 0, I128_HI);
            if (col_stable) {
              std::optional<LinForm> clin;
              I128 clo = 0;
              I128 chi = slice_len_max(s->expr, dom_body, &clin, &clo);
              if (chi < I128_HI) dom_body.tighten_sym(isym, 0, chi - 1);
              if (clin) {
                if (auto d = lin_add(LinForm::make_sym(isym, 1), *clin, -1)) {
                  d->constant = clamp_i128(d->constant + 1);
                  dom_body.add_lin_leq_zero(*d);
                }
              }
            }
          }
        }
        continue_sinks.push_back(nullptr);
        for (const ContractClause &inv : s->invariants) {
          (void)eval_expr(inv.expr, dom_body, true, true);
          refine_cond(inv.expr, true, dom_body);
        }
        if (!silent_trial && s->invariants.count > 0) {
          if (proc->prove) plan.proved_loop_invariants.insert(s);
          else record_retained(s->invariants[0].loc, "loop #invariant trap", "invariant on 'for' loop", true);
        }
        analyze_stmt(s->then_, dom_body, true);
        continue_sinks.pop_back();
        pop_scope(dom_body);

        havoc_loop_vars(s->then_, dom);
        dom.ensure_size(syms);
        return;
      }

      case StmtKind::while_: {
        if (!silent_trial && proc->total && s->decreases.count == 0) {
          error_at(file->src, s->loc, "E0922",
                   "while loop inside #total procedure '" + to_std(proc->name) + "' requires a #decreases(...) termination measure");
          ok = false;
        }
        bool inv_entry_ok = true;
        if (!silent_trial && s->invariants.count > 0 && !dom.unreachable) {
          for (const ContractClause &inv : s->invariants) {
            RelDomain df = dom;
            refine_cond(inv.expr, false, df);
            if (!df.unreachable) inv_entry_ok = false;
          }
        }
        RelDomain dom_inv = dom;
        havoc_while_vars(s->expr, s->then_, dom_inv);
        for (const ContractClause &inv : s->invariants) {
          (void)eval_expr(inv.expr, dom_inv, true, true);
          refine_cond(inv.expr, true, dom_inv);
        }
        (void)eval_expr(s->expr, dom_inv, true, true);

        RelDomain dom_body = dom_inv;
        refine_cond(s->expr, true, dom_body);

        // Snapshot entry values of variables so #decreases can compare post-body vs pre-body!
        std::vector<BoundVal> m_entry;
        bool m_entry_nonneg = true;
        bool m_entry_static_neg = false;
        if (!silent_trial && s->decreases.count > 0 && !dom_body.unreachable) {
          // Create ghost snapshot symbols `sym_0` for every current symbol so `m_entry` stays anchored
          // across assignments inside the loop body!
          const size_t orig_n = syms.size();
          std::vector<int32_t> snap_sym(orig_n, -1);
          for (size_t si = 0; si < orig_n; ++si) {
            int32_t gs = new_sym(syms[si].debug_name + "@entry", syms[si].type_lo, syms[si].type_hi, &dom_body);
            snap_sym[si] = gs;
            dom_body.lo[(size_t)gs] = dom_body.lo[si];
            dom_body.hi[(size_t)gs] = dom_body.hi[si];
            dom_body.non_zero[(size_t)gs] = dom_body.non_zero[si];
            if (auto eq = lin_add(LinForm::make_sym((int32_t)si, 1), LinForm::make_sym(gs, 1), -1)) {
              dom_body.add_lin_eq_zero(*eq);
            }
          }
          m_entry.resize((size_t)s->decreases.count);
          for (int32_t k = 0; k < s->decreases.count; ++k) {
            BoundVal bv = eval_expr(s->decreases[k], dom_body, true, true);
            if (bv.hi < 0) m_entry_static_neg = true;
            if (bv.lo < 0) m_entry_nonneg = false;
            // Rewrite `bv.lin` in terms of `snap_sym` so body assignments to `si` don't clobber `m_entry`!
            if (bv.lin) {
              for (auto &t : bv.lin->terms) {
                if (t.sym >= 0 && (size_t)t.sym < orig_n && snap_sym[(size_t)t.sym] >= 0) {
                  t.sym = snap_sym[(size_t)t.sym];
                }
              }
              bv.lin->normalize();
            }
            m_entry[(size_t)k] = bv;
          }
          if (m_entry_static_neg) {
            error_at(file->src, s->decreases_loc.line ? s->decreases_loc : s->loc, "E0921",
                     "#decreases termination measure on 'while' loop is negative");
            ok = false;
          }
        } else if (!silent_trial && s->decreases.count > 0) {
          // Dead loop body: still type/trap-walk decreases expressions cleanly
          for (const Expr *d : s->decreases) (void)eval_expr(d, dom_body, true, true);
        }

        std::vector<RelDomain> cont_doms;
        continue_sinks.push_back(silent_trial ? nullptr : &cont_doms);
        analyze_stmt(s->then_, dom_body, true);
        continue_sinks.pop_back();

        if (!silent_trial && s->invariants.count > 0) {
          bool inv_pres_ok = inv_entry_ok;
          for (const RelDomain &bd : cont_doms) {
            if (bd.unreachable) continue;
            for (const ContractClause &inv : s->invariants) {
              RelDomain df = bd;
              refine_cond(inv.expr, false, df);
              if (!df.unreachable) inv_pres_ok = false;
            }
          }
          if (!dom_body.unreachable) {
            for (const ContractClause &inv : s->invariants) {
              RelDomain df = dom_body;
              refine_cond(inv.expr, false, df);
              if (!df.unreachable) inv_pres_ok = false;
            }
          }
          if (inv_pres_ok || proc->prove) {
            plan.proved_loop_invariants.insert(s);
          } else {
            record_retained(s->invariants[0].loc, "loop #invariant trap", "inductive loop #invariant", true);
          }
        }

        if (!silent_trial && s->decreases.count > 0 && !m_entry.empty() && !m_entry_static_neg) {
          std::vector<RelDomain> back_edges = std::move(cont_doms);
          if (!dom_body.unreachable) back_edges.push_back(dom_body);

          bool all_back_proved = m_entry_nonneg;
          bool any_back_ge = false;
          for (const RelDomain &bd : back_edges) {
            if (bd.unreachable) continue;
            std::vector<BoundVal> m_next((size_t)s->decreases.count);
            bool next_nonneg = true;
            for (int32_t k = 0; k < s->decreases.count; ++k) {
              // Note: at back-edge, decreases expressions are evaluated BEFORE re-testing `s->expr`,
              // OR only when `s->expr` holds on the next iteration?
              // Wait: if `i` went from `n - 1` to `n`, then `n - i` went from `1` to `0` (`>= 0` AND `< 1`!),
              // AND even if a loop exits when `rem <= 0` (`while rem > 0 #decreases(rem) { rem -= step; }`),
              // evaluating on back-edge ONLY when the next iteration actually continues (`refine_cond(s->expr, true)`)
              // means `rem` going from `1` to `-2` when `step = 3` exits the loop cleanly without false-trapping!!
              m_next[(size_t)k] = eval_expr(s->decreases[k], bd, false, true);
              if (m_next[(size_t)k].lo < 0) next_nonneg = false;
            }
            // Check under `bd` refined with `s->expr == true` (when another iteration actually runs!):
            RelDomain bd_cont = bd;
            refine_cond(s->expr, true, bd_cont);
            if (!bd_cont.unreachable) {
              std::vector<BoundVal> m_cont((size_t)s->decreases.count);
              bool cont_nonneg = true;
              bool cont_neg = false;
              for (int32_t k = 0; k < s->decreases.count; ++k) {
                m_cont[(size_t)k] = eval_expr(s->decreases[k], bd_cont, true, true);
                if (m_cont[(size_t)k].hi < 0) cont_neg = true;
                if (m_cont[(size_t)k].lo < 0) cont_nonneg = false;
              }
              auto [proved_lt, proved_ge] = check_lex_decrease(m_entry, m_cont, bd_cont);
              if (proved_ge || cont_neg) any_back_ge = true;
              if (!(cont_nonneg && proved_lt)) all_back_proved = false;
            } else {
              (void)next_nonneg;
            }
          }
          if (any_back_ge) {
            error_at(file->src, s->decreases_loc.line ? s->decreases_loc : s->loc, "E0921",
                     "#decreases termination measure on 'while' loop does not strictly decrease");
            ok = false;
          } else if (all_back_proved) {
            plan.proved_while_decreases.insert(s);
          } else if (enforce_no_traps) {
            error_at(file->src, s->decreases_loc.line ? s->decreases_loc : s->loc, "E0921",
                     "unproved #decreases non-negativity or strict decrease in " +
                         std::string(proc->total ? "#total" : "#no_traps") + " procedure '" + to_std(proc->name) + "'");
            ok = false;
          }
        }

        RelDomain dom_exit = dom_inv;
        refine_cond(s->expr, false, dom_exit);
        dom = dom_exit;
        dom.ensure_size(syms);
        return;
      }

      case StmtKind::transaction_: {
        record_retained(s->loc, "#transaction undo-log runtime trap", "non-transactional path", in_loop);
        analyze_stmt(s->then_, dom, in_loop);
        return;
      }

      case StmtKind::lease_: {
        (void)eval_expr(s->expr, dom, true, in_loop);
        scopes.emplace_back();
        declare_binding(s->name, s->type, &dom);
        analyze_stmt(s->then_, dom, in_loop);
        pop_scope(dom);
        (void)eval_expr(s->expr2, dom, true, in_loop);
        return;
      }
      case StmtKind::parallel_for: {
        (void)eval_expr(s->expr, dom, true, in_loop);
        (void)eval_expr(s->expr2, dom, true, in_loop);
        (void)eval_expr(s->target, dom, true, in_loop);
        record_retained(s->loc, "parallel_for range/slice trap", "parallel_for admission", in_loop);
        scopes.emplace_back();
        for (const Stmt *vs : s->body)
          if (vs) declare_binding(vs->name, vs->type, &dom);
        analyze_stmt(s->then_, dom, true);
        pop_scope(dom);
        return;
      }
    }
  }

  bool run() {
    if (!proc || proc->foreign || !proc->body) return true;
    enforce_no_traps = (proc->no_traps || proc->total) && !proc->prove;
    proc_hot = enforce_no_traps || proc->contracts.count > 0 || proc->decreases.count > 0;

    scopes.emplace_back();
    RelDomain dom;
    for (const Param &prm : proc->params) {
      declare_binding(prm.name, prm.type, &dom);
    }
    dom.init_from_syms(syms);

    // Seed facts from `#requires(...)` preconditions!
    for (const ContractClause &c : proc->contracts) {
      if (!c.ensures && c.expr) {
        refine_cond(c.expr, true, dom);
      }
    }

    // Evaluate procedure-level `#decreases(...)` at entry (anchored via `@proc_entry` ghost symbols):
    if (proc->decreases.count > 0 && !dom.unreachable) {
      const size_t orig_n = syms.size();
      std::vector<int32_t> snap_sym(orig_n, -1);
      for (size_t si = 0; si < orig_n; ++si) {
        int32_t gs = new_sym(syms[si].debug_name + "@proc_entry", syms[si].type_lo, syms[si].type_hi, &dom);
        snap_sym[si] = gs;
        dom.lo[(size_t)gs] = dom.lo[si];
        dom.hi[(size_t)gs] = dom.hi[si];
        dom.non_zero[(size_t)gs] = dom.non_zero[si];
        if (auto eq = lin_add(LinForm::make_sym((int32_t)si, 1), LinForm::make_sym(gs, 1), -1)) {
          dom.add_lin_eq_zero(*eq);
        }
      }
      entry_decreases_vals.resize((size_t)proc->decreases.count);
      entry_measures_nonneg = true;
      bool static_neg = false;
      for (int32_t k = 0; k < proc->decreases.count; ++k) {
        BoundVal bv = eval_expr(proc->decreases[k], dom, true, false);
        if (bv.hi < 0) static_neg = true;
        if (bv.lo < 0) entry_measures_nonneg = false;
        if (bv.lin) {
          for (auto &t : bv.lin->terms) {
            if (t.sym >= 0 && (size_t)t.sym < orig_n && snap_sym[(size_t)t.sym] >= 0) {
              t.sym = snap_sym[(size_t)t.sym];
            }
          }
          bv.lin->normalize();
        }
        entry_decreases_vals[(size_t)k] = bv;
      }
      if (static_neg) {
        error_at(file->src, proc->decreases_loc.line ? proc->decreases_loc : proc->loc, "E0921",
                 "#decreases measure on procedure '" + to_std(proc->name) + "' is statically negative");
        ok = false;
      } else if (!entry_measures_nonneg && enforce_no_traps) {
        error_at(file->src, proc->decreases_loc.line ? proc->decreases_loc : proc->loc, "E0921",
                 "unproved #decreases non-negativity at entry of '" + to_std(proc->name) + "'");
        ok = false;
      }
    }

    analyze_stmt(proc->body, dom, false);

    // Also check `#ensures(...)` expressions inside `#no_traps` / `#total` procedures so postconditions cannot trap!
    if (enforce_no_traps && proc->contracts.count > 0) {
      RelDomain ens_dom;
      scopes.clear();
      scopes.emplace_back();
      syms.clear();
      for (const Param &prm : proc->params) declare_binding(prm.name, prm.type, &ens_dom);
      if (proc->ret != &T_VOID) declare_binding(Str{"result", 6}, proc->ret, &ens_dom);
      ens_dom.init_from_syms(syms);
      for (const ContractClause &c : proc->contracts) {
        if (!c.ensures && c.expr) refine_cond(c.expr, true, ens_dom);
      }
      for (const ContractClause &c : proc->contracts) {
        if (c.ensures && c.expr) (void)eval_expr(c.expr, ens_dom, true, false);
      }
    }
    return ok;
  }
};

void compute_call_sccs(const File *file, TrapElidePlan &plan) {
  std::vector<const ProcDecl *> procs;
  std::unordered_map<const ProcDecl *, int> idx_of;
  for (const ProcDecl *p : file->procs) {
    if (!p) continue;
    idx_of[p] = (int)procs.size();
    procs.push_back(p);
  }
  const int n = (int)procs.size();
  std::vector<std::vector<int>> adj((size_t)n);
  for (int i = 0; i < n; ++i) {
    const ProcDecl *p = procs[(size_t)i];
    if (!p->body) continue;
    std::function<void(const Expr *)> we = [&](const Expr *e) {
      if (!e) return;
      if (e->kind == ExprKind::call && e->proc) {
        auto it = idx_of.find(e->proc);
        if (it != idx_of.end()) adj[(size_t)i].push_back(it->second);
      }
      we(e->lhs); we(e->rhs); we(e->third);
      for (const Expr *a : e->args) we(a);
      for (const FieldInit &f : e->fields) we(f.value);
    };
    std::function<void(const Stmt *)> ws = [&](const Stmt *s) {
      if (!s) return;
      we(s->expr); we(s->expr2); we(s->target);
      for (const Expr *d : s->decreases) we(d);
      for (const ContractClause &inv : s->invariants) we(inv.expr);
      for (const Stmt *c : s->body) ws(c);
      for (const SwitchCase *arm : s->cases) { we(arm->enum_pattern); ws(arm->body); }
      ws(s->then_); ws(s->else_);
    };
    ws(p->body);
  }

  int timer = 1;
  std::vector<int> disc((size_t)n, 0), low((size_t)n, 0), st;
  std::vector<uint8_t> in_st((size_t)n, 0);
  std::function<void(int)> dfs = [&](int u) {
    disc[(size_t)u] = low[(size_t)u] = timer++;
    st.push_back(u);
    in_st[(size_t)u] = 1;
    for (int v : adj[(size_t)u]) {
      if (!disc[(size_t)v]) {
        dfs(v);
        low[(size_t)u] = std::min(low[(size_t)u], low[(size_t)v]);
      } else if (in_st[(size_t)v]) {
        low[(size_t)u] = std::min(low[(size_t)u], disc[(size_t)v]);
      }
    }
    if (low[(size_t)u] == disc[(size_t)u]) {
      std::vector<int> comp;
      while (true) {
        int w = st.back();
        st.pop_back();
        in_st[(size_t)w] = 0;
        comp.push_back(w);
        if (w == u) break;
      }
      bool self_loop = false;
      if (comp.size() == 1) {
        for (int v : adj[(size_t)u])
          if (v == u) { self_loop = true; break; }
      }
      if (comp.size() > 1 || self_loop) {
        const ProcDecl *rep = procs[(size_t)comp[0]];
        for (int m : comp) {
          plan.recursive_procs.insert(procs[(size_t)m]);
          plan.scc_rep[procs[(size_t)m]] = rep;
        }
      }
    }
  };
  for (int i = 0; i < n; ++i)
    if (!disc[(size_t)i]) dfs(i);
}

bool validate_decreases_and_total(const File *file, const ProcDecl *p, const EmitOptions &opts,
                                  const TrapElidePlan &plan, bool is_template) {
  bool ok = true;
  if (p->foreign) {
    if (p->total) {
      error_at(file->src, p->total_loc.line ? p->total_loc : p->loc, "E0922",
               "#total cannot be applied to #foreign procedure '" + to_std(p->name) + "'");
      ok = false;
    }
    if (p->decreases.count > 0) {
      error_at(file->src, p->decreases_loc.line ? p->decreases_loc : p->loc, "E0921",
               "#decreases cannot be applied to #foreign procedure '" + to_std(p->name) + "'");
      ok = false;
    }
    return ok;
  }

  // Validate purity/effects of procedure-level and statement-level #decreases:
  auto check_dec_slice = [&](Slice<Expr *> decs, Loc dloc) {
    for (const Expr *d : decs) {
      if (!d) continue;
      PureMeasureScan scan;
      scan.scan_expr(d, Loc{});
      if (!scan.reason.empty()) {
        error_at(file->src, scan.witness.line ? scan.witness : dloc, "E0921",
                 "#decreases measure in '" + to_std(p->name) + "' exceeds observer effect bound: " + scan.reason);
        ok = false;
      }
    }
  };
  check_dec_slice(p->decreases, p->decreases_loc);

  std::function<void(const Stmt *)> walk_s = [&](const Stmt *s) {
    if (!s) return;
    if (s->kind == StmtKind::while_ && s->decreases.count > 0) {
      check_dec_slice(s->decreases, s->decreases_loc);
    }
    for (const Stmt *c : s->body) walk_s(c);
    for (const SwitchCase *arm : s->cases) walk_s(arm->body);
    walk_s(s->then_);
    walk_s(s->else_);
  };
  walk_s(p->body);

  if (is_template) return ok;

  if (p->total) {
    const Loc tloc = p->total_loc.line ? p->total_loc : p->loc;
    if (opts.metal || opts.cuda || opts.metal_compute || opts.quantity_device) {
      error_at(file->src, tloc, "E0922", "#total requires a host #stack_bound(bytes) ceiling and is not supported on device profiles");
      ok = false;
    } else if (!p->has_stack_bound) {
      error_at(file->src, tloc, "E0922",
               "#total procedure '" + to_std(p->name) + "' requires an explicit #stack_bound(bytes) declaration");
      ok = false;
    }
    if (p->effect_present && !p->pure_decl) {
      const uint32_t bad = te_declared_effects(p) & ~TOTAL_ALLOWED_EFFECTS;
      if (bad != 0) {
        error_at(file->src, p->effect_loc.line ? p->effect_loc : tloc, "E0922",
                 "#total procedure '" + to_std(p->name) + "' cannot declare effect(s) " + te_effect_names(bad) +
                     " (must stay within #effects(computes, reads, writes))");
        ok = false;
      }
    }
    if (plan.recursive_procs.count(p)) {
      error_at(file->src, tloc, "E0922",
               "#total procedure '" + to_std(p->name) + "' cannot be recursive because #stack_bound requires an acyclic call DAG");
      ok = false;
    }

    // Transitive call/statement confinement for #total:
    std::unordered_set<const ProcDecl *> seen_callees;
    seen_callees.insert(p);
    std::function<void(const Stmt *, const ProcDecl *, Loc)> scan_total_stmt;
    std::function<void(const Expr *, const ProcDecl *, Loc)> scan_total_expr = [&](const Expr *e, const ProcDecl *in_p, Loc root_loc) {
      if (!e || !ok) return;
      Loc at = root_loc.line ? root_loc : e->loc;
      if (e->kind == ExprKind::call) {
        if (e->builtin_print) {
          error_at(file->src, at, "E0922", "#total procedure '" + to_std(p->name) + "' performs I/O via 'print'");
          ok = false;
          return;
        }
        if (e->proc) {
          const ProcDecl *q = e->proc;
          if (q->foreign) {
            error_at(file->src, at, "E0922",
                     "#total procedure '" + to_std(p->name) + "' cannot call #foreign procedure '" + to_std(q->name) + "'");
            ok = false;
            return;
          }
          if (plan.recursive_procs.count(q)) {
            error_at(file->src, at, "E0922",
                     "#total procedure '" + to_std(p->name) + "' reaches recursive procedure '" + to_std(q->name) + "'");
            ok = false;
            return;
          }
          if (q->effect_present && !q->pure_decl) {
            const uint32_t bad = te_declared_effects(q) & ~TOTAL_ALLOWED_EFFECTS;
            if (bad != 0 && !(q->no_traps || q->total)) {
              error_at(file->src, at, "E0922",
                       "#total procedure '" + to_std(p->name) + "' calls '" + to_std(q->name) + "' with disallowed effect(s) " +
                           te_effect_names(bad));
              ok = false;
              return;
            }
          }
          if (seen_callees.insert(q).second) {
            scan_total_stmt(q->body, q, at);
          }
        }
      }
      scan_total_expr(e->lhs, in_p, root_loc);
      scan_total_expr(e->rhs, in_p, root_loc);
      scan_total_expr(e->third, in_p, root_loc);
      for (const Expr *a : e->args) scan_total_expr(a, in_p, root_loc);
      for (const FieldInit &f : e->fields) scan_total_expr(f.value, in_p, root_loc);
    };
    scan_total_stmt = [&](const Stmt *s, const ProcDecl *in_p, Loc root_loc) {
      if (!s || !ok) return;
      Loc at = root_loc.line ? root_loc : s->loc;
      if (s->kind == StmtKind::while_ && s->decreases.count == 0 && in_p != p) {
        error_at(file->src, at, "E0922",
                 "#total procedure '" + to_std(p->name) + "' reaches unbounded 'while' without #decreases in '" +
                     to_std(in_p->name) + "'");
        ok = false;
        return;
      }
      if (s->kind == StmtKind::var && s->uninit) {
        error_at(file->src, at, "E0922",
                 "#total procedure '" + to_std(p->name) + "' cannot use uninitialized '= ---' ('unsafe')");
        ok = false;
        return;
      }
      if (s->kind == StmtKind::lease_) {
        error_at(file->src, at, "E0922",
                 "#total procedure '" + to_std(p->name) + "' cannot enter host '#lease' ('unsafe'/'foreign')");
        ok = false;
        return;
      }
      scan_total_expr(s->expr, in_p, root_loc);
      scan_total_expr(s->expr2, in_p, root_loc);
      scan_total_expr(s->target, in_p, root_loc);
      for (const Stmt *c : s->body) scan_total_stmt(c, in_p, root_loc);
      for (const SwitchCase *arm : s->cases) {
        scan_total_expr(arm->enum_pattern, in_p, root_loc);
        scan_total_stmt(arm->body, in_p, root_loc);
      }
      scan_total_stmt(s->then_, in_p, root_loc);
      scan_total_stmt(s->else_, in_p, root_loc);
    };
    scan_total_stmt(p->body, p, Loc{});
  }
  return ok;
}

} // namespace

bool trap_elide_admit(File *file, const EmitOptions &opts) {
  if (!file) return true;
  auto plan = std::make_shared<TrapElidePlan>();
  plan->codegen_disabled = trap_elide_disabled();
  compute_call_sccs(file, *plan);

  bool ok = true;
  if (file->has_verification_contracts) {
    for (const ProcDecl *gp : file->generics) {
      if (opts.goals && proc_has_hole(gp)) continue;
      if (!validate_decreases_and_total(file, gp, opts, *plan, true)) ok = false;
    }
  }

  std::unordered_set<const ProcDecl *> failed_origins;
  for (const ProcDecl *p : file->procs) {
    if (!p) continue;
    if (p->origin && failed_origins.count(p->origin)) continue;
    const bool skip_goal_traps = opts.goals && proc_has_hole(p);
    bool proc_ok = true;
    if (file->has_verification_contracts && !skip_goal_traps) {
      if (!validate_decreases_and_total(file, p, opts, *plan, false)) proc_ok = false;
    }
    if (proc_ok && !p->foreign && p->body) {
      ProcTrapAnalyzer analyzer{file, p, opts, *plan};
      if (skip_goal_traps) analyzer.enforce_no_traps = false;
      if (!analyzer.run()) proc_ok = false;
    }
    if (!proc_ok) {
      ok = false;
      if (p->origin) failed_origins.insert(p->origin);
    }
  }
  file->trap_elide = std::move(plan);
  return ok;
}

void trap_elide_refresh(File *file, const EmitOptions &opts) {
  if (!file) return;
  auto plan = std::make_shared<TrapElidePlan>();
  plan->codegen_disabled = trap_elide_disabled();
  compute_call_sccs(file, *plan);
  for (const ProcDecl *p : file->procs) {
    if (!p || p->foreign || !p->body) continue;
    ProcTrapAnalyzer analyzer{file, p, opts, *plan};
    analyzer.enforce_no_traps = false;
    (void)analyzer.run();
  }
  file->trap_elide = std::move(plan);
}

} // namespace coax
