// Deterministic property sampling (#forall (...) / #cases / #seed) and minimal
// counterexample shrinking (--shrink-steps / --no-shrink) across #forall and #ref_of (#30).
// Included inside Evaluator (coax/src/eval.cpp).

struct SplitMix64 {
  uint64_t state = 0;
  explicit SplitMix64(uint64_t seed) : state(seed ? seed : 0x9e3779b97f4a7c15ULL) {}
  uint64_t next() {
    uint64_t z = (state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
  }
  uint64_t bounded(uint64_t n) { return n ? (next() % n) : 0; }
};

static uint64_t default_forall_seed(Str name) {
  uint64_t h = 14695981039346656037ULL;
  for (int32_t i = 0; i < name.count; i++) {
    h ^= (uint8_t)name.data[i];
    h *= 1099511628211ULL;
  }
  return h ? h : 0x517cc1b727220a95ULL;
}

static bool can_sample_type_rec(Type t, std::set<Type> &seen) {
  if (!t || t == &T_INVALID || t == &T_VOID || type_is_linear(t)) return false;
  switch (t->kind) {
    case TypeKind::bool_:
    case TypeKind::integer:
    case TypeKind::floating:
    case TypeKind::string_:
      return true;
    case TypeKind::enum_:
      return t->enum_decl && t->enum_decl->members.count > 0;
    case TypeKind::array:
      return t->length > 0 && t->length <= 4096 && can_sample_type_rec(t->elem, seen);
    case TypeKind::view:
      return can_sample_type_rec(t->elem, seen);
    case TypeKind::optional:
      return can_sample_type_rec(t->elem, seen);
    case TypeKind::struct_: {
      if (!t->struct_decl) return false;
      if (!seen.insert(t).second) return true;
      for (const Field &f : t->struct_decl->fields)
        if (!can_sample_type_rec(f.type, seen)) return false;
      return true;
    }
    case TypeKind::union_: {
      if (!t->union_decl || t->union_decl->variants.count == 0) return false;
      if (!seen.insert(t).second) return true;
      for (const UnionVariant &v : t->union_decl->variants)
        if (v.type && v.type != &T_VOID && !can_sample_type_rec(v.type, seen)) return false;
      return true;
    }
    default:
      return false;
  }
}

static bool can_sample_type(Type t) {
  std::set<Type> seen;
  return can_sample_type_rec(t, seen);
}

Value deep_clone_probe_arg(const Value &v, Loc loc) {
  if (!v.type) return v;
  if (v.type->kind == TypeKind::view) {
    Value cv;
    cv.type = v.type;
    cv.offset = 0;
    cv.count = v.count;
    if (v.agg && v.count > 0) {
      auto st = storage(loc);
      st->reserve((size_t)v.count);
      for (int64_t k = 0; k < v.count; k++)
        st->push_back(deep_clone_probe_arg((*v.agg)[(size_t)(v.offset + k)], loc));
      cv.agg = std::move(st);
    }
    return cv;
  }
  return clone(v);
}

Value sample_value(Type t, SplitMix64 &rng, size_t case_idx, Loc loc) {
  if (!t || failed) return {};
  if (t == &T_BOOL) return scalar(&T_BOOL, rng.next() & 1ULL);
  if (t->kind == TypeKind::enum_) {
    int32_t m = t->enum_decl->members.count;
    return scalar(t, t->enum_decl->members[(int32_t)rng.bounded((uint64_t)m)].bits);
  }
  if (t->kind == TypeKind::integer) {
    const int bits = t->bits;
    uint64_t raw = 0;
    const uint64_t mode = rng.bounded(8);
    if (t->is_signed) {
      int64_t lo = bits >= 64 ? INT64_MIN : -(int64_t(1) << (bits - 1));
      int64_t hi = bits >= 64 ? INT64_MAX : ((int64_t(1) << (bits - 1)) - 1);
      int64_t v = 0;
      if (mode == 0) {
        static const int64_t corners[] = {0, 1, -1, 2, -2, 100, 101, -100, 127, -128};
        v = corners[rng.bounded(10)];
      } else if (mode <= 3) {
        int64_t span = std::min<int64_t>(hi, 1000000LL);
        v = (int64_t)rng.bounded((uint64_t)(2 * span + 1)) - span;
      } else if (mode <= 6 || case_idx < 128) {
        int64_t span = bits >= 64 ? (1LL << 40) : hi;
        v = (int64_t)(rng.next() % (uint64_t)(span)) * ((rng.next() & 1) ? 1 : -1);
      } else {
        static const int64_t ext[] = {0, 1, -1, INT32_MAX, INT32_MIN};
        v = (rng.next() & 1) ? ext[rng.bounded(5)] : (int64_t)rng.next();
      }
      if (v < lo) v = lo;
      if (v > hi) v = hi;
      raw = (uint64_t)v;
    } else {
      uint64_t hi = bits >= 64 ? UINT64_MAX : ((uint64_t(1) << bits) - 1);
      if (bits == 8) {
        if (mode <= 2) {
          static const uint8_t b8[] = {0, 1, 2, 127, 128, 254, 255, 255};
          raw = b8[rng.bounded(8)];
        } else {
          raw = rng.bounded(256);
        }
      } else if (mode == 0) {
        static const uint64_t ucorn[] = {0, 1, 2, 100, 101, 255, 256, 65535};
        raw = ucorn[rng.bounded(8)] & hi;
      } else if (mode <= 5 || case_idx < 128) {
        uint64_t cap = std::min<uint64_t>(hi, 1ULL << 40);
        raw = rng.bounded(cap + 1);
      } else {
        raw = (rng.next() & 1) ? hi : (rng.next() & hi);
      }
    }
    return scalar(t, raw);
  }
  if (t->kind == TypeKind::floating) {
    Value v;
    v.type = t;
    uint64_t m = rng.bounded(8);
    double d = 0.0;
    if (m == 0) {
      static const double fcorn[] = {0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 100.0, -100.0};
      d = fcorn[rng.bounded(8)];
    } else if (m <= 5) {
      d = ((double)(int64_t)(rng.bounded(200001)) - 100000.0) / 16.0;
    } else {
      d = ((double)(int64_t)(rng.bounded(20000001)) - 10000000.0) * 0.001;
    }
    v.f = t->bits == 32 ? (double)(float)d : d;
    return v;
  }
  if (t == &T_STRING) {
    size_t len = (size_t)rng.bounded(17);
    Value v;
    v.type = &T_STRING;
    if (len > 0) {
      auto cs = std::make_shared<CtString>(file->ct_memory, len);
      for (size_t i = 0; i < len; i++) {
        static const char alphabet[] = "ab01_xyz\n ";
        cs->bytes[i] = (rng.bounded(4) == 0) ? (char)(32 + rng.bounded(95)) : alphabet[rng.bounded(10)];
      }
      v.s = {cs->bytes.get(), (int32_t)len};
      v.string_owner = std::move(cs);
    }
    return v;
  }
  if (t->kind == TypeKind::array) {
    Value v;
    v.type = t;
    v.agg = storage(loc);
    v.agg->reserve((size_t)t->length);
    for (int64_t i = 0; i < t->length && !failed; i++)
      v.agg->push_back(sample_value(t->elem, rng, case_idx, loc));
    return v;
  }
  if (t->kind == TypeKind::view) {
    int64_t len = (int64_t)rng.bounded(17);
    Value v;
    v.type = t;
    v.offset = 0;
    v.count = len;
    if (len > 0) {
      v.agg = storage(loc);
      v.agg->reserve((size_t)len);
      for (int64_t i = 0; i < len && !failed; i++)
        v.agg->push_back(sample_value(t->elem, rng, case_idx, loc));
    }
    return v;
  }
  if (t->kind == TypeKind::optional) {
    if (rng.bounded(4) == 0) return sum_value(t, 0, {}, loc);
    return sum_value(t, 1, sample_value(t->elem, rng, case_idx, loc), loc);
  }
  if (t->kind == TypeKind::struct_) {
    Value v;
    v.type = t;
    v.agg = storage(loc);
    for (const Field &f : t->struct_decl->fields)
      v.agg->push_back(sample_value(f.type, rng, case_idx, loc));
    return v;
  }
  if (t->kind == TypeKind::union_) {
    uint32_t ord = (uint32_t)rng.bounded((uint64_t)t->union_decl->variants.count);
    Type pt = t->union_decl->variants[(int32_t)ord].type;
    Value pay = (pt && pt != &T_VOID) ? sample_value(pt, rng, case_idx, loc) : Value{};
    return sum_value(t, ord, std::move(pay), loc);
  }
  return zero(t, loc);
}

static std::string coax_escape_str(Str s) {
  std::string out = "\"";
  for (int32_t i = 0; i < s.count; i++) {
    unsigned char c = (unsigned char)s.data[i];
    if (c == '"') out += "\\\"";
    else if (c == '\\') out += "\\\\";
    else if (c == '\n') out += "\\n";
    else if (c == '\r') out += "\\r";
    else if (c == '\t') out += "\\t";
    else if (c < 0x20 || c >= 0x7f) {
      char buf[8];
      snprintf(buf, sizeof buf, "\\x%02x", (unsigned)c);
      out += buf;
    } else out += (char)c;
  }
  out += "\"";
  return out;
}

static std::string show_ext(const Value &v) {
  Type t = v.type;
  if (!t) return "void";
  if (t == &T_BOOL || t->kind == TypeKind::enum_ || t->kind == TypeKind::integer) return show(v);
  if (t->kind == TypeKind::floating) {
    if (std::isnan(v.f)) return "NaN";
    if (std::isinf(v.f)) return v.f < 0 ? "-Inf" : "Inf";
    if (v.f == 0.0 && std::signbit(v.f)) return "-0.0";
    char buf[64];
    snprintf(buf, sizeof buf, t->bits == 32 ? "%.7g" : "%.15g", v.f);
    std::string s = buf;
    if (s.find('.') == std::string::npos && s.find('e') == std::string::npos && s.find('E') == std::string::npos)
      s += ".0";
    return s;
  }
  if (t == &T_STRING) return coax_escape_str(v.s);
  if (t->kind == TypeKind::array) {
    std::string s = "[";
    if (v.agg) {
      for (size_t i = 0; i < v.agg->size(); i++) {
        if (i) s += ", ";
        s += show_ext((*v.agg)[i]);
      }
    }
    return s + "]";
  }
  if (t->kind == TypeKind::view) {
    std::string s = "[";
    for (int64_t i = 0; i < v.count && v.agg; i++) {
      if (i) s += ", ";
      s += show_ext((*v.agg)[(size_t)(v.offset + i)]);
    }
    return s + "]";
  }
  if (t->kind == TypeKind::optional) {
    if (v.sum_tag == 0) return "null";
    return "some(" + (v.agg && !v.agg->empty() ? show_ext((*v.agg)[0]) : std::string()) + ")";
  }
  if (t->kind == TypeKind::struct_ && t->struct_decl) {
    std::string s = t->name + ".{";
    for (int32_t i = 0; i < t->struct_decl->fields.count && v.agg && (size_t)i < v.agg->size(); i++) {
      if (i) s += ", ";
      s += to_std(t->struct_decl->fields[i].name) + " = " + show_ext((*v.agg)[(size_t)i]);
    }
    return s + "}";
  }
  if (t->kind == TypeKind::union_ && t->union_decl) {
    const UnionVariant &uv = t->union_decl->variants[(int32_t)v.sum_tag];
    std::string s = t->name + ".{" + to_std(uv.name);
    if (uv.type && uv.type != &T_VOID && v.agg && !v.agg->empty())
      s += " = " + show_ext((*v.agg)[0]);
    return s + "}";
  }
  return show(v);
}

static std::string coax_lit_for_value(const Value &v, std::vector<std::string> &setup_lines, int &tmp_id) {
  Type t = v.type;
  if (!t) return "0";
  if (t == &T_BOOL) return v.bits ? "true" : "false";
  if (t->kind == TypeKind::enum_ && t->enum_decl) {
    for (const EnumMember &m : t->enum_decl->members)
      if (m.bits == v.bits) return to_std(t->enum_decl->name) + "." + to_std(m.name);
    return "cast(" + t->name + ") " + std::to_string((unsigned long long)v.bits);
  }
  if (t->kind == TypeKind::integer) {
    if (t->is_signed) {
      int64_t sv = (int64_t)v.bits;
      if (sv == INT64_MIN) return "(-9223372036854775807 - 1)";
      return std::to_string((long long)sv);
    }
    return std::to_string((unsigned long long)v.bits);
  }
  if (t->kind == TypeKind::floating) {
    if (t->bits == 32) {
      float fv = (float)v.f;
      uint32_t fb = 0;
      memcpy(&fb, &fv, 4);
      if (!std::isfinite(fv) || (fv == 0.0f && std::signbit(fv)))
        return "f32_from_bits(" + std::to_string(fb) + ")";
      char buf[64];
      snprintf(buf, sizeof buf, "%.9g", (double)fv);
      std::string s = buf;
      if (s.find('e') != std::string::npos || s.find('E') != std::string::npos)
        return "f32_from_bits(" + std::to_string(fb) + ")";
      if (s.find('.') == std::string::npos) s += ".0";
      return s + "f32";
    }
    uint64_t db = 0;
    memcpy(&db, &v.f, 8);
    if (!std::isfinite(v.f) || (v.f == 0.0 && std::signbit(v.f)))
      return "f64_from_bits(" + std::to_string((unsigned long long)db) + ")";
    char buf[64];
    snprintf(buf, sizeof buf, "%.17g", v.f);
    std::string s = buf;
    if (s.find('e') != std::string::npos || s.find('E') != std::string::npos)
      return "f64_from_bits(" + std::to_string((unsigned long long)db) + ")";
    if (s.find('.') == std::string::npos) s += ".0";
    return s;
  }
  if (t == &T_STRING) return coax_escape_str(v.s);
  if (t->kind == TypeKind::array) {
    std::string s = t->name + ".[";
    for (int64_t i = 0; i < t->length && v.agg && (size_t)i < v.agg->size(); i++) {
      if (i) s += ", ";
      s += coax_lit_for_value((*v.agg)[(size_t)i], setup_lines, tmp_id);
    }
    return s + "]";
  }
  if (t->kind == TypeKind::view) {
    int id = tmp_id++;
    std::string bname = "coax_sbuf_" + std::to_string(id);
    if (v.count <= 0 || !v.agg) {
      setup_lines.push_back("  " + bname + ": [1] " + t->elem->name + ";");
      return bname + "[0..<0]";
    }
    std::string arr = "[" + std::to_string((long long)v.count) + "] " + t->elem->name;
    std::string lit = arr + ".[";
    for (int64_t i = 0; i < v.count; i++) {
      if (i) lit += ", ";
      lit += coax_lit_for_value((*v.agg)[(size_t)(v.offset + i)], setup_lines, tmp_id);
    }
    lit += "]";
    setup_lines.push_back("  " + bname + ": " + arr + " = " + lit + ";");
    return bname + "[..]";
  }
  if (t->kind == TypeKind::optional) {
    if (v.sum_tag == 0) return "null";
    return "some(" + coax_lit_for_value((*v.agg)[0], setup_lines, tmp_id) + ")";
  }
  if (t->kind == TypeKind::struct_ && t->struct_decl) {
    std::string s = t->name + ".{";
    for (int32_t i = 0; i < t->struct_decl->fields.count && v.agg && (size_t)i < v.agg->size(); i++) {
      if (i) s += ", ";
      s += to_std(t->struct_decl->fields[i].name) + " = " +
           coax_lit_for_value((*v.agg)[(size_t)i], setup_lines, tmp_id);
    }
    return s + "}";
  }
  if (t->kind == TypeKind::union_ && t->union_decl) {
    const UnionVariant &uv = t->union_decl->variants[(int32_t)v.sum_tag];
    std::string s = t->name + ".{" + to_std(uv.name);
    if (uv.type && uv.type != &T_VOID && v.agg && !v.agg->empty())
      s += " = " + coax_lit_for_value((*v.agg)[0], setup_lines, tmp_id);
    return s + "}";
  }
  return "0";
}

static bool value_equals_zero(const Value &v) {
  if (!v.type) return true;
  Type t = v.type;
  if (t == &T_BOOL || t->kind == TypeKind::integer) return v.bits == 0;
  if (t->kind == TypeKind::floating) return v.f == 0.0 && !std::signbit(v.f);
  if (t == &T_STRING) return v.s.count == 0;
  if (t->kind == TypeKind::optional) return v.sum_tag == 0;
  if (t->kind == TypeKind::array && v.agg) {
    for (const Value &el : *v.agg)
      if (!value_equals_zero(el)) return false;
    return true;
  }
  return false;
}

bool shrink_value_rec(Value &val, bool has_int_bounds, int64_t dom_lo, int64_t dom_hi,
                      uint64_t &probes, uint64_t max_probes, Loc loc,
                      const std::function<bool()> &reproduces) {
  if (probes >= max_probes || !val.type) return false;
  bool changed = false;
  Type t = val.type;

  auto try_set = [&](Value cand) -> bool {
    if (probes >= max_probes) return false;
    Value saved = clone(val);
    val = std::move(cand);
    probes++;
    if (reproduces()) {
      changed = true;
      return true;
    }
    val = std::move(saved);
    return false;
  };

  if (t == &T_BOOL) {
    if (val.bits != 0) try_set(scalar(&T_BOOL, 0));
    return changed;
  }
  if (t->kind == TypeKind::enum_ && t->enum_decl && t->enum_decl->members.count > 0) {
    int32_t cur_idx = 0;
    for (int32_t i = 0; i < t->enum_decl->members.count; i++)
      if (t->enum_decl->members[i].bits == val.bits) { cur_idx = i; break; }
    if (cur_idx > 0 && !try_set(scalar(t, t->enum_decl->members[0].bits))) {
      int32_t lo = 0, hi = cur_idx;
      while (hi - lo > 1 && probes < max_probes) {
        int32_t mid = lo + (hi - lo) / 2;
        if (try_set(scalar(t, t->enum_decl->members[mid].bits))) hi = mid;
        else lo = mid;
      }
    }
    return changed;
  }
  if (t->kind == TypeKind::integer) {
    if (t->is_signed) {
      int64_t cur = (int64_t)val.bits;
      int64_t z = has_int_bounds ? std::max(dom_lo, std::min<int64_t>(0, dom_hi)) : 0;
      if (cur == z) return false;
      if (try_set(scalar(t, (uint64_t)z))) return true;
      if (cur < 0) {
        int64_t t_hi = t->bits >= 64 ? INT64_MAX : ((int64_t(1) << (t->bits - 1)) - 1);
        int64_t pos = (cur == INT64_MIN) ? t_hi : -cur;
        if (pos <= t_hi && (!has_int_bounds || (pos >= dom_lo && pos <= dom_hi))) {
          if (try_set(scalar(t, (uint64_t)pos))) cur = pos;
        }
      }
      if (cur > z + 1 && (!has_int_bounds || (z + 1 >= dom_lo && z + 1 <= dom_hi))) {
        if (try_set(scalar(t, (uint64_t)(z + 1)))) return true;
      }
      if (cur > z) {
        int64_t lo = z, hi = cur;
        while (hi - lo > 1 && probes < max_probes) {
          int64_t mid = lo + (hi - lo) / 2;
          if (try_set(scalar(t, (uint64_t)mid))) hi = mid;
          else lo = mid;
        }
      } else if (cur < z) {
        int64_t lo = cur, hi = z;
        while (hi - lo > 1 && probes < max_probes) {
          int64_t mid = lo + (hi - lo + 1) / 2;
          if (try_set(scalar(t, (uint64_t)mid))) lo = mid;
          else hi = mid;
        }
      }
    } else {
      uint64_t cur = val.bits;
      if (cur == 0) return false;
      if (try_set(scalar(t, 0))) return true;
      if (cur > 1 && try_set(scalar(t, 1))) return true;
      uint64_t lo = 0, hi = cur;
      while (hi - lo > 1 && probes < max_probes) {
        uint64_t mid = lo + (hi - lo) / 2;
        if (try_set(scalar(t, mid))) hi = mid;
        else lo = mid;
      }
    }
    return changed;
  }
  if (t->kind == TypeKind::floating) {
    auto mk_f = [&](double d) {
      Value fv;
      fv.type = t;
      fv.f = t->bits == 32 ? (double)(float)d : d;
      return fv;
    };
    double cur = val.f;
    if (cur == 0.0 && !std::signbit(cur)) return false;
    if (try_set(mk_f(0.0))) return true;
    const bool special = std::isnan(cur) || std::isinf(cur);
    if ((special || std::fabs(cur) > 1.0 || std::floor(cur) != cur) && try_set(mk_f(1.0))) cur = val.f;
    else if ((special || cur < -1.0 || (cur < 0.0 && std::ceil(cur) != cur)) && try_set(mk_f(-1.0))) cur = val.f;
    else if (special && try_set(mk_f(-0.0))) return true;
    if (std::isfinite(cur) && cur < 0.0 && try_set(mk_f(-cur))) cur = val.f;
    if (std::isfinite(cur)) {
      double tr = std::trunc(cur);
      if (tr != cur && try_set(mk_f(tr))) cur = val.f;
      if (std::fabs(cur) >= 2.0 && std::fabs(cur) <= 1e15) {
        int64_t sign = cur < 0.0 ? -1 : 1;
        int64_t lo = 0, hi = (int64_t)std::fabs(cur);
        for (int step = 0; step < 20 && hi - lo > 1 && probes < max_probes; step++) {
          int64_t mid = lo + (hi - lo) / 2;
          if (try_set(mk_f((double)(sign * mid)))) hi = mid;
          else lo = mid;
        }
        cur = val.f;
      }
      if (std::floor(cur) != cur) {
        double pass_b = std::trunc(cur);
        double fail_b = cur;
        for (int step = 0; step < 16 && probes < max_probes; step++) {
          double mid = t->bits == 32 ? (double)(float)(pass_b + (fail_b - pass_b) * 0.5)
                                     : (pass_b + (fail_b - pass_b) * 0.5);
          if (mid == pass_b || mid == fail_b) break;
          if (try_set(mk_f(mid))) fail_b = mid;
          else pass_b = mid;
        }
      }
    }
    return changed;
  }
  if (t == &T_STRING) {
    if (val.s.count == 0) return false;
    auto mk_prefix = [&](int32_t len) {
      Value sv;
      sv.type = &T_STRING;
      if (len > 0) {
        auto cs = std::make_shared<CtString>(file->ct_memory, (size_t)len);
        memcpy(cs->bytes.get(), val.s.data, (size_t)len);
        sv.s = {cs->bytes.get(), len};
        sv.string_owner = std::move(cs);
      }
      return sv;
    };
    if (try_set(mk_prefix(0))) return true;
    int32_t lo = 0, hi = val.s.count;
    while (hi - lo > 1 && probes < max_probes) {
      int32_t mid = lo + (hi - lo) / 2;
      if (try_set(mk_prefix(mid))) hi = mid;
      else lo = mid;
    }
    for (int32_t i = 0; i < val.s.count && probes < max_probes; i++) {
      if (val.s.data[i] != 'a') {
        Value sv = mk_prefix(val.s.count);
        sv.string_owner->bytes[(size_t)i] = 'a';
        try_set(std::move(sv));
      }
    }
    return changed;
  }
  if (t->kind == TypeKind::view) {
    if (val.count > 0 && val.agg) {
      auto mk_len = [&](int64_t n) {
        Value vv;
        vv.type = t;
        vv.offset = 0;
        vv.count = n;
        if (n > 0) {
          vv.agg = storage(loc);
          vv.agg->reserve((size_t)n);
          for (int64_t i = 0; i < n; i++) vv.agg->push_back(clone((*val.agg)[(size_t)(val.offset + i)]));
        }
        return vv;
      };
      if (!try_set(mk_len(0))) {
        int64_t lo = 0, hi = val.count;
        while (hi - lo > 1 && probes < max_probes) {
          int64_t mid = lo + (hi - lo) / 2;
          if (try_set(mk_len(mid))) hi = mid;
          else lo = mid;
        }
      }
    }
    if (val.count > 0 && val.agg) {
      Value z_el = zero(t->elem, loc);
      std::function<void(int64_t, int64_t)> zero_chunk = [&](int64_t lo, int64_t hi) {
        if (probes >= max_probes || lo >= hi) return;
        bool any_nz = false;
        for (int64_t i = lo; i < hi; i++)
          if (!value_equals_zero((*val.agg)[(size_t)(val.offset + i)])) { any_nz = true; break; }
        if (!any_nz) return;
        Value cand = deep_clone_probe_arg(val, loc);
        for (int64_t i = lo; i < hi; i++) (*cand.agg)[(size_t)i] = clone(z_el);
        if (try_set(std::move(cand))) return;
        if (hi - lo > 1) {
          int64_t mid = lo + (hi - lo) / 2;
          zero_chunk(mid, hi);
          zero_chunk(lo, mid);
        }
      };
      zero_chunk(0, val.count);
      for (int64_t i = 0; i < val.count && probes < max_probes; i++)
        if (shrink_value_rec((*val.agg)[(size_t)(val.offset + i)], false, 0, 0, probes, max_probes, loc, reproduces))
          changed = true;
    }
    return changed;
  }
  if (t->kind == TypeKind::array && val.agg) {
    Value z_el = zero(t->elem, loc);
    std::function<void(size_t, size_t)> zero_chunk = [&](size_t lo, size_t hi) {
      if (probes >= max_probes || lo >= hi) return;
      bool any_nz = false;
      for (size_t i = lo; i < hi; i++)
        if (!value_equals_zero((*val.agg)[i])) { any_nz = true; break; }
      if (!any_nz) return;
      Value cand = clone(val);
      for (size_t i = lo; i < hi; i++) (*cand.agg)[i] = clone(z_el);
      if (try_set(std::move(cand))) return;
      if (hi - lo > 1) {
        size_t mid = lo + (hi - lo) / 2;
        zero_chunk(mid, hi);
        zero_chunk(lo, mid);
      }
    };
    zero_chunk(0, val.agg->size());
    for (size_t i = 0; i < val.agg->size() && probes < max_probes; i++)
      if (shrink_value_rec((*val.agg)[i], false, 0, 0, probes, max_probes, loc, reproduces))
        changed = true;
    return changed;
  }
  if (t->kind == TypeKind::optional) {
    if (val.sum_tag == 1) {
      if (try_set(sum_value(t, 0, {}, loc))) return true;
      if (val.agg && !val.agg->empty() &&
          shrink_value_rec((*val.agg)[0], false, 0, 0, probes, max_probes, loc, reproduces))
        changed = true;
    }
    return changed;
  }
  if (t->kind == TypeKind::struct_ && val.agg) {
    for (size_t i = 0; i < val.agg->size() && probes < max_probes; i++)
      if (shrink_value_rec((*val.agg)[i], false, 0, 0, probes, max_probes, loc, reproduces))
        changed = true;
    return changed;
  }
  if (t->kind == TypeKind::union_ && val.agg && !val.agg->empty()) {
    if (shrink_value_rec((*val.agg)[0], false, 0, 0, probes, max_probes, loc, reproduces))
      changed = true;
    return changed;
  }
  return changed;
}

static std::string extract_body_inner_source(const Source *src, const Stmt *body) {
  if (!src || !body || body->loc.offset < 0 || (size_t)body->loc.offset >= src->text.size())
    return "  #assert false;";
  const std::string &txt = src->text;
  size_t pos = (size_t)body->loc.offset;
  while (pos < txt.size() && txt[pos] != '{') pos++;
  if (pos >= txt.size()) return "  #assert false;";
  const size_t open = pos;
  int depth = 0;
  for (size_t i = open; i < txt.size(); i++) {
    char c = txt[i];
    if (c == '/' && i + 1 < txt.size() && txt[i + 1] == '/') {
      while (i < txt.size() && txt[i] != '\n') i++;
      continue;
    }
    if (c == '/' && i + 1 < txt.size() && txt[i + 1] == '*') {
      i += 2;
      while (i + 1 < txt.size() && !(txt[i] == '*' && txt[i + 1] == '/')) i++;
      i++;
      continue;
    }
    if (c == '"') {
      i++;
      while (i < txt.size() && txt[i] != '"') {
        if (txt[i] == '\\' && i + 1 < txt.size()) i++;
        i++;
      }
      continue;
    }
    if (c == '{') depth++;
    else if (c == '}') {
      depth--;
      if (depth == 0) {
        std::string inner = txt.substr(open + 1, i - open - 1);
        while (!inner.empty() && (inner.front() == '\n' || inner.front() == '\r')) inner.erase(inner.begin());
        while (!inner.empty() && (inner.back() == ' ' || inner.back() == '\t' || inner.back() == '\n' || inner.back() == '\r'))
          inner.pop_back();
        return inner.empty() ? std::string() : ("  " + inner);
      }
    }
  }
  return "  #assert false;";
}

static std::string format_tuple_cex(const ProcDecl *p, const std::vector<Value> &vals) {
  std::string out;
  for (size_t i = 0; i < vals.size() && i < (size_t)p->params.count; i++) {
    if (i) out += ", ";
    out += to_std(p->params[(int32_t)i].name) + " = " + show_ext(vals[i]);
  }
  return out;
}

static std::string escape_test_title(const std::string &s) {
  std::string out;
  for (char c : s) {
    if (c == '"' || c == '\\') out += '\\';
    if (c == '\n' || c == '\r') out += ' ';
    else out += c;
  }
  return out;
}

static std::string build_forall_reproducer(const Source *src, const CheckDecl *c, const std::vector<Value> &vals) {
  const ProcDecl *p = c->proc;
  std::vector<std::string> setup;
  int tmp_id = 0;
  std::vector<std::string> binds;
  for (size_t i = 0; i < vals.size() && i < (size_t)p->params.count; i++) {
    const Param &prm = p->params[(int32_t)i];
    std::string lit = coax_lit_for_value(vals[i], setup, tmp_id);
    binds.push_back("  " + to_std(prm.name) + ": " + prm.type->name + " = " + lit + ";");
  }
  std::string out = "#test \"regression: " + escape_test_title(to_std(c->name)) + "\" {\n";
  for (const std::string &ln : setup) out += ln + "\n";
  for (const std::string &ln : binds) out += ln + "\n";
  std::string body = extract_body_inner_source(src, p->body);
  if (!body.empty()) out += body + "\n";
  out += "}";
  return out;
}

static std::string build_ref_of_reproducer(const ProcDecl *called, const std::vector<Value> &vals) {
  std::vector<std::string> setup;
  int tmp_id = 0;
  std::string args_str;
  for (size_t i = 0; i < vals.size() && i < (size_t)called->params.count; i++) {
    if (i) args_str += ", ";
    std::string lit = coax_lit_for_value(vals[i], setup, tmp_id);
    Type pt = called->params[(int32_t)i].type;
    if (pt && pt->kind == TypeKind::integer && pt != T_INT)
      lit = "cast(" + pt->name + ") " + lit;
    args_str += lit;
  }
  std::string out = "#test \"regression: " + escape_test_title(to_std(called->name)) + "\" {\n";
  for (const std::string &ln : setup) out += ln + "\n";
  if (called->ret && called->ret != &T_VOID)
    out += "  _ := " + to_std(called->name) + "(" + args_str + ");\n";
  else
    out += "  " + to_std(called->name) + "(" + args_str + ");\n";
  out += "}";
  return out;
}

void shrink_forall_failure(CheckDecl *c, std::vector<Value> &cur_vals,
                           const std::vector<bool> &has_bounds,
                           const std::vector<int64_t> &lo_bounds,
                           const std::vector<int64_t> &hi_bounds,
                           CheckOutcome *out) {
  ProcDecl *p = c->proc;
  out->initial_counterexample = format_tuple_cex(p, cur_vals);
  if (!g_no_shrink && g_shrink_steps > 0 && out->code != "E0400") {
    const std::string target_code = out->code;
    Loc best_loc = out->loc;
    std::string best_msg = out->message;
    uint64_t probes = 0;
    const uint64_t max_probes = g_shrink_steps;
    const uint64_t probe_step_cap = std::max<uint64_t>(65536, std::min<uint64_t>(max_steps, 2000000));

    auto reproduces = [&]() -> bool {
      Evaluator pev{file};
      pev.quiet = true;
      pev.in_shrink_probe = true;
      pev.max_steps = probe_step_cap;
      if (c->traversal) pev.traversal_limit = c->traversal;
      try {
        CtFrame frame;
        frame.procedure = p;
        for (size_t i = 0; i < cur_vals.size(); i++)
          frame.locals.push_back({p->params[(int32_t)i].name, pev.deep_clone_probe_arg(cur_vals[i], c->loc), true});
        Value ignored;
        pev.stmt(p->body, frame, &ignored);
      } catch (...) {
        return false;
      }
      if (pev.failed && !pev.steps_exceeded && pev.fail_code == target_code) {
        best_loc = pev.fail_loc;
        best_msg = pev.fail_message;
        return true;
      }
      return false;
    };

    for (int pass = 0; pass < 2 && probes < max_probes; pass++) {
      bool any_changed = false;
      for (size_t i = 0; i < cur_vals.size() && probes < max_probes; i++) {
        bool hb = i < has_bounds.size() && has_bounds[i];
        int64_t dl = hb ? lo_bounds[i] : 0;
        int64_t dh = hb ? hi_bounds[i] : 0;
        if (shrink_value_rec(cur_vals[i], hb, dl, dh, probes, max_probes, c->loc, reproduces))
          any_changed = true;
      }
      if (!any_changed) break;
    }
    out->shrink_probes = probes;
    out->loc = best_loc;
    out->message = best_msg;
  }
  out->counterexample = format_tuple_cex(p, cur_vals);
  if (out->counterexample == out->initial_counterexample && !out->has_seed_info)
    out->initial_counterexample.clear();
  out->reproducer = build_forall_reproducer(file->src, c, cur_vals);
}

void shrink_ref_of_call(Loc call_loc, ProcDecl *called, const std::vector<Value> &pre_args) {
  if (!called || pre_args.size() != (size_t)called->params.count) return;
  for (const Value &v : pre_args)
    if (!can_sample_type(v.type)) return;
  std::vector<Value> cur_vals;
  cur_vals.reserve(pre_args.size());
  for (const Value &v : pre_args) cur_vals.push_back(deep_clone_probe_arg(v, call_loc));
  const std::string init_cex = format_tuple_cex(called, cur_vals);

  if (!g_no_shrink && g_shrink_steps > 0) {
    uint64_t probes = 0;
    const uint64_t max_probes = g_shrink_steps;
    const uint64_t probe_step_cap = std::max<uint64_t>(65536, std::min<uint64_t>(max_steps, 2000000));
    Arena scratch;
    std::vector<Expr *> arg_exprs(cur_vals.size());
    for (size_t i = 0; i < cur_vals.size(); i++) {
      Expr *ae = make<Expr>(&scratch);
      ae->kind = ExprKind::ident;
      ae->loc = call_loc;
      ae->text = called->params[(int32_t)i].name;
      ae->type = called->params[(int32_t)i].type;
      arg_exprs[i] = ae;
    }
    Expr call_expr{};
    call_expr.kind = ExprKind::call;
    call_expr.loc = call_loc;
    call_expr.text = called->name;
    call_expr.proc = called;
    call_expr.type = called->ret;
    call_expr.args = {arg_exprs.data(), (int32_t)arg_exprs.size()};

    auto reproduces = [&]() -> bool {
      Evaluator pev{file};
      pev.quiet = true;
      pev.in_shrink_probe = true;
      pev.max_steps = probe_step_cap;
      try {
        CtFrame frame;
        frame.procedure = called;
        for (size_t i = 0; i < cur_vals.size(); i++)
          frame.locals.push_back({called->params[(int32_t)i].name, pev.deep_clone_probe_arg(cur_vals[i], call_loc), true});
        (void)pev.expr(&call_expr, frame, true);
      } catch (...) {
        return false;
      }
      return pev.failed && !pev.steps_exceeded && pev.fail_code == "E0406" &&
             pev.fail_message.rfind("#ref_of mismatch", 0) == 0;
    };

    for (int pass = 0; pass < 2 && probes < max_probes; pass++) {
      bool any_changed = false;
      for (size_t i = 0; i < cur_vals.size() && probes < max_probes; i++) {
        if (shrink_value_rec(cur_vals[i], false, 0, 0, probes, max_probes, call_loc, reproduces))
          any_changed = true;
      }
      if (!any_changed) break;
    }
    shrunk_probes = probes;
  }
  shrunk_cex = format_tuple_cex(called, cur_vals);
  shrunk_init_cex = (shrunk_cex != init_cex) ? init_cex : std::string();
  shrunk_repro = build_ref_of_reproducer(called, cur_vals);
}
