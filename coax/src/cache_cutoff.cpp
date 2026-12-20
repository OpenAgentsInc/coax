// Declaration-level interface/body hashes, per-symbol library read-set early
// cutoff (coax.unit-reads.v1 / coax.unit-decls.v1), and per-check transitive
// call-closure verdict caching (coax.check-verdict.v1).
// Included by main.cpp after library_closure() and library_key().

namespace coax {

static bool check_cache_disabled() {
  if (g_no_check_cache) return true;
  const char *env = getenv("COAX_CHECK_CACHE");
  if (env && (!strcmp(env, "0") || !strcmp(env, "off") || !strcmp(env, "false"))) return true;
  const char *full = getenv("COAX_MUTATION_FULL");
  if (full && *full && strcmp(full, "0") != 0) return true;
  const char *ls = getenv("COAX_CTIR_LOCKSTEP");
  if (ls && *ls && strcmp(ls, "0") != 0) return true;
  return false;
}

#ifndef COAX_BOOTSTRAP_IMPORTER
namespace cutoff_detail {

// Bijective length-prefixed binary encoder for collision-free canonical hashing.
struct CanonBuf {
  std::string buf;
  CanonBuf() { buf.reserve(512); }
  explicit CanonBuf(const char *domain) {
    buf.reserve(512);
    str_view(domain);
  }
  void u8(uint8_t v) { buf.push_back((char)v); }
  void b(bool v) { u8(v ? 1 : 0); }
  void i32(int32_t v) { buf.append((const char *)&v, sizeof v); }
  void u32(uint32_t v) { buf.append((const char *)&v, sizeof v); }
  void i64(int64_t v) { buf.append((const char *)&v, sizeof v); }
  void u64(uint64_t v) { buf.append((const char *)&v, sizeof v); }
  void f64(double v) {
    uint64_t bits = 0;
    memcpy(&bits, &v, sizeof bits);
    u64(bits);
  }
  void str(Str s) {
    const uint32_t n = s.count > 0 ? (uint32_t)s.count : 0u;
    u32(n);
    if (n && s.data) buf.append(s.data, n);
  }
  void str_view(std::string_view s) {
    const uint32_t n = (uint32_t)s.size();
    u32(n);
    if (n) buf.append(s.data(), n);
  }
  std::string finish() const { return debug_source_hash(buf); }
};

static std::string escape_field(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  static const char hex[] = "0123456789abcdef";
  for (unsigned char c : s) {
    if (c == '\\' || c == '\t' || c == '\n' || c == '\r' || c < 0x20 || c == 0x7f) {
      out.push_back('\\');
      out.push_back('x');
      out.push_back(hex[c >> 4]);
      out.push_back(hex[c & 15]);
    } else {
      out.push_back((char)c);
    }
  }
  return out;
}

static bool unescape_field(std::string_view s, std::string *out) {
  out->clear();
  out->reserve(s.size());
  auto hval = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
  };
  for (size_t i = 0; i < s.size(); i++) {
    if (s[i] == '\\') {
      if (i + 3 >= s.size() || s[i + 1] != 'x') return false;
      const int hi = hval(s[i + 2]), lo = hval(s[i + 3]);
      if (hi < 0 || lo < 0) return false;
      out->push_back((char)(hi * 16 + lo));
      i += 3;
    } else {
      out->push_back(s[i]);
    }
  }
  return true;
}

static bool parse_u64_strict(std::string_view s, uint64_t *out) {
  if (s.empty()) return false;
  uint64_t v = 0;
  for (char c : s) {
    if (c < '0' || c > '9') return false;
    const uint64_t d = (uint64_t)(c - '0');
    if (v > (UINT64_MAX - d) / 10) return false;
    v = v * 10 + d;
  }
  *out = v;
  return true;
}

static bool is_hex64(std::string_view s) {
  bool cpp_ok = (s.size() == 64);
  if (cpp_ok) {
    for (char c : s) {
      if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) { cpp_ok = false; break; }
    }
  }
  if (CC_is_hex64({s.data(), (int64_t)s.size()}) != cpp_ok) {
    fprintf(stderr, "coax: CC_is_hex64 lockstep mismatch\n"); abort();
  }
  return cpp_ok;
}

static void split_tabs(std::string_view line, std::vector<std::string_view> *fields) {
  fields->clear();
  size_t start = 0;
  for (;;) {
    const size_t tab = line.find('\t', start);
    if (tab == std::string_view::npos) {
      fields->push_back(line.substr(start));
      return;
    }
    fields->push_back(line.substr(start, tab - start));
    start = tab + 1;
  }
}

// Self-authenticating atomic cache records in $COAX_CHECK_CACHE.
// Every record embeds its schema, its exact lookup key, its body, and a
// trailing SHA-256 over the preceding bytes, written exclusively via
// check_cache_put (temp + std::rename under .account flock).
static std::atomic<uint64_t> g_cutoff_temp_seq{0};

static void write_signed_record(const std::string &dir, const std::string &key, const char *schema, const std::string &body) {
  if (dir.empty() || key.empty() || check_cache_disabled()) return;
  std::string payload = std::string(schema) + "\nkey\t" + key + "\n" + body;
  const std::string digest = debug_source_hash(payload);
  if (digest.size() != 64) return;
  payload += "sha256\t" + digest + "\n";
  std::error_code ec;
  if (!(std::filesystem::create_directories(dir, ec), !ec || std::filesystem::is_directory(dir, ec))) return;
  const uint64_t seq = ++g_cutoff_temp_seq;
  const std::string temp = dir + "/." + key + "." + std::to_string((long long)getpid()) + "." + std::to_string((unsigned long long)seq);
  if (!write_file(temp, payload)) {
    unlink(temp.c_str());
    return;
  }
  const std::string path = dir + "/" + key;
  if (check_cache_put(dir, temp, path, payload.size())) {
    (void)0;
  }
}

static bool read_signed_record(const std::string &dir, const std::string &key, const char *schema, std::string *body_out) {
  if (dir.empty() || key.empty() || check_cache_disabled()) return false;
  const std::string path = dir + "/" + key;
  struct stat st;
  if (stat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > (32ll << 20)) return false;
  std::string raw;
  if (!read_record(path, &raw)) return false;
  // Footer must be "\nsha256\t<64-hex>\n" (72 bytes after preceding '\n').
  if (raw.size() < 80 || raw.back() != '\n') return false;
  const size_t footer_pos = raw.size() - 72;
  if (footer_pos == 0 || raw[footer_pos - 1] != '\n') return false;
  if (raw.compare(footer_pos, 7, "sha256\t") != 0) return false;
  const std::string_view expected_sha(raw.data() + footer_pos + 7, 64);
  if (!is_hex64(expected_sha)) return false;
  const std::string actual_sha = debug_source_hash(raw.substr(0, footer_pos));
  if (actual_sha != expected_sha) return false;

  const std::string_view signed_part(raw.data(), footer_pos);
  const size_t nl1 = signed_part.find('\n');
  if (nl1 == std::string_view::npos || signed_part.substr(0, nl1) != schema) return false;
  const size_t nl2 = signed_part.find('\n', nl1 + 1);
  if (nl2 == std::string_view::npos) return false;
  const std::string_view key_line = signed_part.substr(nl1 + 1, nl2 - (nl1 + 1));
  if (key_line.size() != 4 + key.size() || key_line.substr(0, 4) != "key\t" || key_line.substr(4) != key) return false;

  cache_touch(path);
  body_out->assign(signed_part.data() + nl2 + 1, signed_part.size() - (nl2 + 1));
  return true;
}

// Host C compiler toolchain identity for native check verdicts ($COAX_CC,
// resolved compiler binary SHA-256, optimization/SDK environment, and flags).
static std::string resolve_cc_executable(const std::string &cc) {
  if (cc.empty()) return "";
  if (cc.find('/') != std::string::npos) {
    std::error_code ec;
    auto p = std::filesystem::weakly_canonical(cc, ec);
    return ec ? cc : p.string();
  }
  const char *path_env = getenv("PATH");
  const std::string path_str = path_env && *path_env ? path_env : "/usr/bin:/bin";
  size_t pos = 0;
  while (pos <= path_str.size()) {
    const size_t colon = path_str.find(':', pos);
    const std::string dir = colon == std::string::npos ? path_str.substr(pos) : path_str.substr(pos, colon - pos);
    const std::string cand = (dir.empty() ? "." : dir) + "/" + cc;
    if (access(cand.c_str(), X_OK) == 0) {
      std::error_code ec;
      auto p = std::filesystem::weakly_canonical(cand, ec);
      return ec ? cand : p.string();
    }
    if (colon == std::string::npos) break;
    pos = colon + 1;
  }
  return "";
}

static std::string cc_toolchain_identity() {
  const NativeMode mode = native_mode();
  if (mode == NativeMode::off) return "evaluator-only";
  static std::mutex mu;
  static std::string cached_env_sig, cached_hash;
  auto env_or = [](const char *k) -> std::string {
    const char *v = getenv(k);
    return v ? std::string(v) : std::string();
  };
  const std::string cc_raw = env_or("COAX_CC");
  const std::string cc = cc_raw.empty() ? "cc" : cc_raw;
  std::string env_sig = "cc=" + cc + "\npath=" + env_or("PATH") + "\nopt=" + env_or("COAX_NATIVE_CHECKS_OPT") +
                        "\nsdk=" + env_or("SDKROOT") + "\ndev=" + env_or("DEVELOPER_DIR") +
                        "\nmac=" + env_or("MACOSX_DEPLOYMENT_TARGET") + "\ncpath=" + env_or("CPATH") +
                        "\ncinc=" + env_or("C_INCLUDE_PATH") + "\nlib=" + env_or("LIBRARY_PATH") +
                        "\nno_elide=" + env_or("COAX_NO_TRAP_ELIDE") +
                        "\nmode=" + native_key();
  {
    std::lock_guard<std::mutex> lock(mu);
    if (!cached_hash.empty() && cached_env_sig == env_sig) return cached_hash;
  }
  const std::string resolved = resolve_cc_executable(cc);
  std::string cc_sha = "unresolved";
  if (!resolved.empty()) {
    struct stat st;
    std::string memo_key;
    if (stat(resolved.c_str(), &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
#ifdef __APPLE__
      const long long mt = (long long)st.st_mtimespec.tv_sec * 1000000000LL + st.st_mtimespec.tv_nsec;
      const long long ct = (long long)st.st_ctimespec.tv_sec * 1000000000LL + st.st_ctimespec.tv_nsec;
#else
      const long long mt = (long long)st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec;
      const long long ct = (long long)st.st_ctim.tv_sec * 1000000000LL + st.st_ctim.tv_nsec;
#endif
      memo_key = "cc\t" + resolved + "\t" + std::to_string((long long)st.st_dev) + ":" +
                 std::to_string((long long)st.st_ino) + ":" + std::to_string((long long)st.st_size) + ":" +
                 std::to_string(mt) + ":" + std::to_string(ct);
    }
    if (memo_key.empty() || !serve_find_cutoff(memo_key, &cc_sha)) {
      cc_sha = profile_file_hash(resolved);
      if (!memo_key.empty() && cc_sha.size() == 64) serve_keep_cutoff(memo_key, cc_sha);
    }
  }
  CanonBuf b("coax.cc-toolchain.v1");
  b.str_view(env_sig);
  b.str_view(resolved);
  b.str_view(cc_sha);
  b.str_view("-std=c11 -w -ffp-contract=off -fno-builtin-sin -fno-builtin-cos -pthread -lm");
#ifdef __APPLE__
  for (const char *dev_root : {"/Library/Developer/CommandLineTools/usr/bin/clang",
                               "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang"}) {
    struct stat st;
    if (stat(dev_root, &st) == 0) {
      b.str_view(dev_root);
      b.i64((int64_t)st.st_size);
      b.i64((int64_t)st.st_mtimespec.tv_sec);
    }
  }
#endif
  const std::string h = b.finish();
  if (!h.empty()) {
    std::lock_guard<std::mutex> lock(mu);
    cached_env_sig = std::move(env_sig);
    cached_hash = h;
  }
  return h;
}

static bool has_borrowed_type(Type type, std::set<Type> &seen) {
  if (!type || !seen.insert(type).second) return false;
  if (type->kind == TypeKind::view || type->kind == TypeKind::string_) return true;
  if (type->kind == TypeKind::array) return has_borrowed_type(type->elem, seen);
  if (type->kind == TypeKind::struct_ && type->struct_decl) {
    for (const Field &f : type->struct_decl->fields) if (has_borrowed_type(f.type, seen)) return true;
  }
  if (type->kind == TypeKind::result && has_borrowed_type(type->sum_error, seen)) return true;
  if ((type->kind == TypeKind::result || type->kind == TypeKind::optional) && has_borrowed_type(type->elem, seen)) return true;
  if (type->kind == TypeKind::union_ && type->union_decl) {
    for (const UnionVariant &v : type->union_decl->variants) if (has_borrowed_type(v.type, seen)) return true;
  }
  return false;
}

static bool has_borrowed_type(Type type) {
  std::set<Type> seen;
  return has_borrowed_type(type, seen);
}

// Per-File semantic declaration hashes and check call-closure digests, captured
// after checking and effect contract verification (before evaluate() folds
// #run expressions in place, preserving all compile-time call edges).
struct DeclHashTable {
  const Source *src = nullptr;
  const File *file = nullptr;
  bool built = false;

  std::unordered_map<const EnumDecl *, std::string> enum_key, enum_iface;
  std::unordered_map<const UnionDecl *, std::string> union_key, union_iface;
  std::unordered_map<const StructDecl *, std::string> struct_key, struct_iface, struct_body;
  std::unordered_map<const StructDecl *, std::string> gstruct_key, gstruct_iface, gstruct_body;
  std::unordered_map<const ConstDecl *, std::string> const_key, const_iface, const_body;
  std::unordered_map<const ProcDecl *, std::string> proc_key, proc_iface, proc_body;
  std::unordered_map<std::string, const ProcDecl *> proc_by_key;
  std::unordered_map<const ProcDecl *, std::string> gproc_key, gproc_iface, gproc_body;
  std::unordered_map<Type, std::string> type_memo;

  std::unordered_set<const void *> visiting_iface;
  std::unordered_set<const void *> visiting_body;

  std::vector<std::string> check_own_hash;
  std::vector<std::string> check_closure_digest;

  std::string unit_owner_tag(Loc loc) const {
    if (!src) return "?";
    for (const GeneratedRegion &reg : src->generated) {
      if (loc.offset >= reg.start && loc.offset < reg.end) {
        const SourceUnit *du = source_unit_at(src, reg.directive);
        return "gen:" + reg.prefix + ":" + (du ? tree_path(du->canonical) : std::string("?"));
      }
    }
    const SourceUnit *u = source_unit_at(src, loc);
    if (!u) return "?";
    return tree_path(u->canonical) + "\x1f" + u->module + "\x1f" + (u->authority ? "1" : "0") + "\x1f" +
           std::to_string(u->script) + "\x1f" + u->script_name;
  }

  void hash_unit_token_span(Loc loc, int32_t end, std::string *sig_out, std::string *full_out) const {
    CanonBuf full_b("coax.template-tokens.v1");
    CanonBuf sig_b("coax.template-sig-tokens.v1");
    const SourceUnit *u = src ? source_unit_at(src, loc) : nullptr;
    if (!u || !u->lexed || end <= loc.offset || loc.offset < u->begin || end > u->end) {
      full_b.str_view(unit_owner_tag(loc));
      sig_b.str_view(unit_owner_tag(loc));
      *sig_out = sig_b.finish();
      *full_out = full_b.finish();
      return;
    }
    const int32_t rel_lo = loc.offset - u->begin;
    const int32_t rel_hi = end - u->begin;
    const UnitLex &lx = *u->lexed;
    std::vector<size_t> idxs;
    for (size_t i = 0; i < lx.tokens.size(); i++) {
      const UnitToken &ut = lx.tokens[i];
      if ((Tok)ut.kind == Tok::eof) continue;
      if (ut.offset >= rel_lo && ut.offset < rel_hi) idxs.push_back(i);
    }
    size_t sig_end = idxs.size();
    if (!idxs.empty()) {
      size_t close_pos = idxs.size() - 1;
      if ((Tok)lx.tokens[idxs[close_pos]].kind == Tok::semicolon && close_pos > 0) close_pos--;
      if ((Tok)lx.tokens[idxs[close_pos]].kind == Tok::rbrace) {
        int depth = 0;
        for (size_t p = close_pos + 1; p-- > 0;) {
          const Tok k = (Tok)lx.tokens[idxs[p]].kind;
          if (k == Tok::rparen || k == Tok::rbracket || k == Tok::rbrace) depth++;
          else if (k == Tok::lparen || k == Tok::lbracket || k == Tok::lbrace) depth--;
          if (depth == 0) {
            if (k == Tok::lbrace && p > 0) sig_end = p;
            break;
          }
        }
      }
    }
    auto put_ut = [&](CanonBuf &b, const UnitToken &ut) {
      b.u8(ut.kind);
      b.str(Str{u->text.data() + ut.text, ut.count});
      const Tok tk = (Tok)ut.kind;
      if (tk == Tok::int_lit || tk == Tok::float_lit || tk == Tok::string_lit) {
        b.u64(ut.int_value);
        b.f64(ut.float_value);
        b.u8(ut.float_bits);
        if (ut.decoded >= 0) b.str(Str{lx.decoded.data() + ut.decoded, ut.decoded_count});
        else b.u32(0);
      }
    };
    for (size_t k = 0; k < idxs.size(); k++) {
      put_ut(full_b, lx.tokens[idxs[k]]);
      if (k < sig_end) put_ut(sig_b, lx.tokens[idxs[k]]);
    }
    *sig_out = sig_b.finish();
    *full_out = full_b.finish();
  }

  std::string get_enum_key(const EnumDecl *d) {
    auto it = enum_key.find(d);
    if (it != enum_key.end()) return it->second;
    std::string k = unit_owner_tag(d->loc) + "\x1f" "enum" "\x1f" + to_std(d->name);
    enum_key.emplace(d, k);
    return k;
  }

  std::string get_union_key(const UnionDecl *d) {
    auto it = union_key.find(d);
    if (it != union_key.end()) return it->second;
    std::string k = unit_owner_tag(d->loc) + "\x1f" "union" "\x1f" + to_std(d->name);
    union_key.emplace(d, k);
    return k;
  }

  std::string get_struct_key(const StructDecl *d) {
    auto it = struct_key.find(d);
    if (it != struct_key.end()) return it->second;
    std::string k;
    if (is_builtin_meta_struct(d)) {
      k = "meta" "\x1f" "struct" "\x1f" + to_std(d->name);
    } else {
      const StructDecl *base = d->origin ? d->origin : d;
      k = unit_owner_tag(base->loc) + "\x1f" "struct" "\x1f" + to_std(d->name) + "\x1f" + (d->origin ? to_std(d->key) : std::string());
    }
    struct_key.emplace(d, k);
    return k;
  }

  std::string get_gstruct_key(const StructDecl *d) {
    auto it = gstruct_key.find(d);
    if (it != gstruct_key.end()) return it->second;
    std::string k = unit_owner_tag(d->loc) + "\x1f" "gstruct" "\x1f" + to_std(d->name);
    gstruct_key.emplace(d, k);
    return k;
  }

  std::string get_const_key(const ConstDecl *d) {
    auto it = const_key.find(d);
    if (it != const_key.end()) return it->second;
    std::string k = unit_owner_tag(d->loc) + "\x1f" "const" "\x1f" + to_std(d->name);
    const_key.emplace(d, k);
    return k;
  }

  std::string get_proc_key(const ProcDecl *p) {
    auto it = proc_key.find(p);
    if (it != proc_key.end()) return it->second;
    const ProcDecl *base = p->origin ? p->origin : p;
    std::string sig = "(";
    for (int32_t i = 0; i < p->params.count; i++) {
      if (i) sig += ",";
      sig += p->params[i].type ? p->params[i].type->name : "?";
      if (p->params[i].type_expr && p->params[i].type_expr->read_only) sig += ":ro";
    }
    sig += ")->" + (p->ret ? p->ret->name : std::string("?"));
    std::string k = unit_owner_tag(base->loc) + "\x1f" "proc" "\x1f" + to_std(p->name) + "\x1f" + std::to_string(p->scope) +
                    "\x1f" + (p->origin ? to_std(p->key) : std::string()) + "\x1f" + sig;
    if (proc_by_key.count(k) && proc_by_key[k] != p) {
      int ord = 1;
      while (proc_by_key.count(k + "#" + std::to_string(ord))) ord++;
      k += "#" + std::to_string(ord);
    }
    proc_key.emplace(p, k);
    proc_by_key[k] = p;
    return k;
  }

  std::string get_gproc_key(const ProcDecl *p) {
    auto it = gproc_key.find(p);
    if (it != gproc_key.end()) return it->second;
    std::string k = unit_owner_tag(p->loc) + "\x1f" "gproc" "\x1f" + to_std(p->name) + "#" + std::to_string(p->params.count);
    gproc_key.emplace(p, k);
    return k;
  }

  std::string hash_type(Type t) {
    if (!t) return "null";
    const bool cycle_sensitive = (t->kind == TypeKind::struct_ && t->struct_decl && visiting_iface.count(t->struct_decl)) ||
                                 (t->kind == TypeKind::union_ && t->union_decl && visiting_iface.count(t->union_decl));
    if (!cycle_sensitive) {
      auto it = type_memo.find(t);
      if (it != type_memo.end()) return it->second;
    }
    CanonBuf b("coax.type.v1");
    b.u8((uint8_t)t->kind);
    b.str_view(t->name);
    b.i32(t->size);
    b.i32(t->align);
    b.i32(t->bits);
    b.b(t->is_signed);
    b.i64(t->length);
    b.i32(t->scope);
    b.i32(t->sum_payload_offset);
    b.i32(t->sum_default);
    b.b(t->physical != nullptr);
    if (t->physical) b.str_view(hash_type(t->physical));
    b.b(t->elem != nullptr);
    if (t->elem) b.str_view(hash_type(t->elem));
    b.b(t->sum_error != nullptr);
    if (t->sum_error) b.str_view(hash_type(t->sum_error));
    if (t->kind == TypeKind::struct_ && t->struct_decl) {
      if (visiting_iface.count(t->struct_decl)) {
        b.u8(2);
        b.str_view(get_struct_key(t->struct_decl));
      } else {
        b.u8(1);
        b.str_view(get_struct_iface(t->struct_decl));
      }
    } else if (t->kind == TypeKind::enum_ && t->enum_decl) {
      b.u8(3);
      b.str_view(get_enum_iface(t->enum_decl));
    } else if (t->kind == TypeKind::union_ && t->union_decl) {
      if (visiting_iface.count(t->union_decl)) {
        b.u8(5);
        b.str_view(get_union_key(t->union_decl));
      } else {
        b.u8(4);
        b.str_view(get_union_iface(t->union_decl));
      }
    } else {
      b.u8(0);
    }
    std::string h = b.finish();
    if (!cycle_sensitive && visiting_iface.empty()) type_memo.emplace(t, h);
    return h;
  }

  void encode_type_expr(CanonBuf &b, const TypeExpr *te) {
    if (!te) { b.u8(0); return; }
    b.u8(1);
    b.u8((uint8_t)te->kind);
    b.str(te->name);
    b.b(te->read_only);
    encode_expr(b, te->length);
    encode_type_expr(b, te->elem);
  }

  void encode_ct_value(CanonBuf &b, const Value *v) {
    if (!v) { b.u8(0); return; }
    b.u8(1);
    b.str_view(hash_type(v->type));
    b.u64(v->bits);
    b.f64(v->f);
    b.str(v->s);
    b.i64(v->offset);
    b.i64(v->count);
    b.u32(v->sum_tag);
    if (v->agg) {
      b.u32((uint32_t)v->agg->size());
      for (const Value &el : *v->agg) encode_ct_value(b, &el);
    } else {
      b.u32(0);
    }
  }

  void encode_expr(CanonBuf &b, const Expr *e) {
    if (!e) { b.u8(0); return; }
    b.u8(1);
    b.u8((uint8_t)e->kind);
    b.u8(e->effects);
    b.u8(e->own_effects);
    b.str_view(hash_type(e->type));
    b.u64(e->int_value);
    b.f64(e->float_value);
    b.str(e->text);
    b.u8((uint8_t)e->op);
    b.b(e->trunc);
    b.b(e->negative);
    b.b(e->folded);
    b.b(e->compiler_generated);
    b.i32(e->field_index);
    b.u8(e->lowering);
    b.u8(e->mutation_status);
    b.u8((uint8_t)e->mutation_op);
    b.b(e->builtin_print);
    b.u8((uint8_t)e->byte_intrinsic);
    b.u8((uint8_t)e->intrinsic);
    b.i32(e->sum_variant);
    b.b(e->propagate_type != nullptr);
    if (e->propagate_type) b.str_view(hash_type(e->propagate_type));
    if (e->proc) {
      b.u8(1);
      b.str_view(get_proc_iface(e->proc));
    } else {
      b.u8(0);
    }
    if (e->mutation_proc) {
      b.u8(1);
      b.str_view(get_proc_iface(e->mutation_proc));
    } else {
      b.u8(0);
    }
    if (e->constant) {
      b.u8(1);
      b.str_view(get_const_iface(e->constant));
    } else {
      b.u8(0);
    }
    if (e->kind == ExprKind::ct_value) encode_ct_value(b, e->ct);
    if (e->kind == ExprKind::old_) b.i32(e->old_index);
    encode_type_expr(b, e->type_expr);
    encode_expr(b, e->lhs);
    encode_expr(b, e->rhs);
    encode_expr(b, e->third);
    b.i32(e->args.count);
    for (int32_t i = 0; i < e->args.count; i++) encode_expr(b, e->args[i]);
    b.i32(e->fields.count);
    for (int32_t i = 0; i < e->fields.count; i++) {
      b.str(e->fields[i].name);
      b.i32(e->fields[i].field);
      encode_expr(b, e->fields[i].value);
    }
  }

  void encode_stmt(CanonBuf &b, const Stmt *s) {
    if (!s) { b.u8(0); return; }
    b.u8(1);
    b.u8((uint8_t)s->kind);
    b.str(s->name);
    b.str(s->name2);
    encode_type_expr(b, s->type_expr);
    b.str_view(hash_type(s->type));
    b.b(s->uninit);
    b.b(s->lease_write);
    b.b(s->effect_present);
    b.b(s->pure_decl);
    b.i32(s->effect_names.count);
    for (int32_t i = 0; i < s->effect_names.count; i++) b.str(s->effect_names[i].name);
    b.b(s->has_stack_bound);
    if (s->has_stack_bound) b.i64(s->stack_bound);
    b.u8((uint8_t)s->op);
    b.u8(s->own_effects);
    encode_expr(b, s->expr);
    encode_expr(b, s->expr2);
    encode_expr(b, s->target);
    b.i32(s->decreases.count);
    for (int32_t i = 0; i < s->decreases.count; i++) encode_expr(b, s->decreases[i]);
    b.i32(s->invariants.count);
    for (int32_t i = 0; i < s->invariants.count; i++) encode_expr(b, s->invariants[i].expr);
    b.i32(s->body.count);
    for (int32_t i = 0; i < s->body.count; i++) encode_stmt(b, s->body[i]);
    encode_stmt(b, s->then_);
    encode_stmt(b, s->else_);
    b.i32(s->cases.count);
    for (int32_t i = 0; i < s->cases.count; i++) {
      const SwitchCase *c = s->cases[i];
      if (!c) { b.u8(0); continue; }
      b.u8(1);
      b.str(c->name);
      b.u64(c->tag_value);
      encode_expr(b, c->enum_pattern);
      if (c->binding) {
        b.u8(1);
        b.str(c->binding->name);
        b.str_view(hash_type(c->binding->type));
      } else {
        b.u8(0);
      }
      encode_stmt(b, c->body);
    }
  }

  void collect_ct_callees_expr(const Expr *e, std::unordered_set<const void *> &seen, std::vector<std::string> *deps) {
    if (!e || !seen.insert(e).second) return;
    if (e->proc) collect_ct_callees_proc(e->proc, seen, deps);
    if (e->mutation_proc) collect_ct_callees_proc(e->mutation_proc, seen, deps);
    if (e->constant && seen.insert(e->constant).second) {
      deps->push_back("C:" + get_const_key(e->constant) + ":" + get_const_body(e->constant));
    }
    if (e->type && e->type->kind == TypeKind::struct_ && e->type->struct_decl && seen.insert(e->type->struct_decl).second) {
      const StructDecl *sd = e->type->struct_decl;
      for (const Field &f : sd->fields) collect_ct_callees_expr(f.init, seen, deps);
      for (const ContractClause &inv : sd->invariants) collect_ct_callees_expr(inv.expr, seen, deps);
    }
    if (e->type_expr) collect_ct_callees_type_expr(e->type_expr, seen, deps);
    collect_ct_callees_expr(e->lhs, seen, deps);
    collect_ct_callees_expr(e->rhs, seen, deps);
    collect_ct_callees_expr(e->third, seen, deps);
    for (const Expr *a : e->args) collect_ct_callees_expr(a, seen, deps);
    for (const FieldInit &fi : e->fields) collect_ct_callees_expr(fi.value, seen, deps);
  }

  void collect_ct_callees_type_expr(const TypeExpr *te, std::unordered_set<const void *> &seen, std::vector<std::string> *deps) {
    for (; te; te = te->elem) collect_ct_callees_expr(te->length, seen, deps);
  }

  void collect_ct_callees_stmt(const Stmt *s, std::unordered_set<const void *> &seen, std::vector<std::string> *deps) {
    if (!s) return;
    if (s->type && s->type->kind == TypeKind::struct_ && s->type->struct_decl && seen.insert(s->type->struct_decl).second) {
      for (const Field &f : s->type->struct_decl->fields) collect_ct_callees_expr(f.init, seen, deps);
    }
    if (s->type_expr) collect_ct_callees_type_expr(s->type_expr, seen, deps);
    collect_ct_callees_expr(s->expr, seen, deps);
    collect_ct_callees_expr(s->expr2, seen, deps);
    collect_ct_callees_expr(s->target, seen, deps);
    for (const Expr *d : s->decreases) collect_ct_callees_expr(d, seen, deps);
    for (const ContractClause &inv : s->invariants) collect_ct_callees_expr(inv.expr, seen, deps);
    for (const Stmt *ch : s->body) collect_ct_callees_stmt(ch, seen, deps);
    collect_ct_callees_stmt(s->then_, seen, deps);
    collect_ct_callees_stmt(s->else_, seen, deps);
    for (const SwitchCase *arm : s->cases) {
      if (!arm) continue;
      collect_ct_callees_expr(arm->enum_pattern, seen, deps);
      collect_ct_callees_stmt(arm->body, seen, deps);
    }
  }

  void collect_ct_callees_proc(const ProcDecl *p, std::unordered_set<const void *> &seen, std::vector<std::string> *deps) {
    if (!p || !seen.insert(p).second) return;
    deps->push_back("P:" + get_proc_key(p) + ":" + get_proc_body(p));
    if (p->ref_of && p->ref_of->target) collect_ct_callees_proc(p->ref_of->target, seen, deps);
    for (const ContractClause &c : p->contracts) collect_ct_callees_expr(c.expr, seen, deps);
    for (const Expr *d : p->decreases) collect_ct_callees_expr(d, seen, deps);
    collect_ct_callees_stmt(p->body, seen, deps);
  }

  void find_run_sites_expr(const Expr *e, std::unordered_set<const void *> &seen, std::vector<std::string> *deps) {
    if (!e) return;
    if (e->kind == ExprKind::run) {
      collect_ct_callees_expr(e->lhs, seen, deps);
      return;
    }
    if (e->type_expr) find_run_sites_type_expr(e->type_expr, seen, deps);
    find_run_sites_expr(e->lhs, seen, deps);
    find_run_sites_expr(e->rhs, seen, deps);
    find_run_sites_expr(e->third, seen, deps);
    for (const Expr *a : e->args) find_run_sites_expr(a, seen, deps);
    for (const FieldInit &fi : e->fields) find_run_sites_expr(fi.value, seen, deps);
  }

  void find_run_sites_type_expr(const TypeExpr *te, std::unordered_set<const void *> &seen, std::vector<std::string> *deps) {
    for (; te; te = te->elem) if (te->length) collect_ct_callees_expr(te->length, seen, deps);
  }

  void find_run_sites_stmt(const Stmt *s, std::unordered_set<const void *> &seen, std::vector<std::string> *deps) {
    if (!s) return;
    if (s->type_expr) find_run_sites_type_expr(s->type_expr, seen, deps);
    find_run_sites_expr(s->expr, seen, deps);
    find_run_sites_expr(s->expr2, seen, deps);
    find_run_sites_expr(s->target, seen, deps);
    for (const Expr *d : s->decreases) find_run_sites_expr(d, seen, deps);
    for (const ContractClause &inv : s->invariants) find_run_sites_expr(inv.expr, seen, deps);
    for (const Stmt *ch : s->body) find_run_sites_stmt(ch, seen, deps);
    find_run_sites_stmt(s->then_, seen, deps);
    find_run_sites_stmt(s->else_, seen, deps);
    for (const SwitchCase *arm : s->cases) {
      if (!arm) continue;
      find_run_sites_expr(arm->enum_pattern, seen, deps);
      find_run_sites_stmt(arm->body, seen, deps);
    }
  }

  std::string get_enum_iface(const EnumDecl *d) {
    auto it = enum_iface.find(d);
    if (it != enum_iface.end()) return it->second;
    if (!visiting_iface.insert(d).second) return "cycle:enum:" + get_enum_key(d);
    CanonBuf b("coax.iface.enum.v1");
    b.str_view(get_enum_key(d));
    b.b(d->flags);
    if (d->type) {
      b.i32(d->type->size);
      b.i32(d->type->align);
      b.i32(d->type->scope);
      b.i32(d->type->bits);
      b.b(d->type->is_signed);
      b.str_view(hash_type(d->type->elem));
    }
    encode_type_expr(b, d->base_expr);
    b.i32(d->members.count);
    for (int32_t i = 0; i < d->members.count; i++) {
      const EnumMember &m = d->members[i];
      b.str(m.name);
      b.u64(m.bits);
      encode_expr(b, m.value);
    }
    visiting_iface.erase(d);
    std::string h = b.finish();
    enum_iface.emplace(d, h);
    return h;
  }

  std::string get_union_iface(const UnionDecl *d) {
    auto it = union_iface.find(d);
    if (it != union_iface.end()) return it->second;
    if (!visiting_iface.insert(d).second) return "cycle:union:" + get_union_key(d);
    CanonBuf b("coax.iface.union.v1");
    b.str_view(get_union_key(d));
    if (d->type) {
      b.i32(d->type->size);
      b.i32(d->type->align);
      b.i32(d->type->scope);
      b.i32(d->type->sum_payload_offset);
      b.i32(d->type->sum_default);
    }
    b.i32(d->variants.count);
    for (int32_t i = 0; i < d->variants.count; i++) {
      const UnionVariant &v = d->variants[i];
      b.str(v.name);
      b.u32(v.ordinal);
      b.str_view(hash_type(v.type));
      encode_type_expr(b, v.type_expr);
    }
    visiting_iface.erase(d);
    std::string h = b.finish();
    union_iface.emplace(d, h);
    return h;
  }

  std::string get_struct_iface(const StructDecl *d) {
    auto it = struct_iface.find(d);
    if (it != struct_iface.end()) return it->second;
    if (!visiting_iface.insert(d).second) return "cycle:struct:" + get_struct_key(d);
    CanonBuf b("coax.iface.struct.v1");
    b.str_view(get_struct_key(d));
    b.b(d->generic);
    b.b(d->persisted);
    b.b(d->linear);
    b.u8(d->identity);
    b.str(d->compatibility_metadata);
    if (d->type) {
      b.i32(d->type->size);
      b.i32(d->type->align);
      b.i32(d->type->scope);
      b.b(d->type->physical != nullptr);
      if (d->type->physical) b.str_view(hash_type(d->type->physical));
    }
    b.i32(d->fields.count);
    for (int32_t i = 0; i < d->fields.count; i++) {
      const Field &f = d->fields[i];
      b.str(f.name);
      b.i32(f.offset);
      b.b(f.counter);
      b.b(f.flat);
      b.b(f.depth);
      b.str_view(hash_type(f.type));
      encode_type_expr(b, f.type_expr);
      encode_expr(b, f.init);
    }
    b.i32(d->invariants.count);
    for (int32_t i = 0; i < d->invariants.count; i++) {
      encode_expr(b, d->invariants[i].expr);
    }
    visiting_iface.erase(d);
    std::string h = b.finish();
    struct_iface.emplace(d, h);
    return h;
  }

  std::string get_struct_body(const StructDecl *d) {
    auto it = struct_body.find(d);
    if (it != struct_body.end()) return it->second;
    if (!visiting_body.insert(d).second) return "cycle-body:struct:" + get_struct_key(d);
    const std::string iface = get_struct_iface(d);
    std::unordered_set<const void *> seen;
    std::vector<std::string> deps;
    for (const Field &f : d->fields) collect_ct_callees_expr(f.init, seen, &deps);
    for (const ContractClause &inv : d->invariants) collect_ct_callees_expr(inv.expr, seen, &deps);
    std::sort(deps.begin(), deps.end());
    deps.erase(std::unique(deps.begin(), deps.end()), deps.end());
    CanonBuf b("coax.body.struct.v1");
    b.str_view(iface);
    b.u32((uint32_t)deps.size());
    for (const std::string &dep : deps) b.str_view(dep);
    visiting_body.erase(d);
    std::string h = b.finish();
    struct_body.emplace(d, h);
    return h;
  }

  std::string get_const_body(const ConstDecl *d) {
    auto it = const_body.find(d);
    if (it != const_body.end()) return it->second;
    if (!visiting_body.insert(d).second) return "cycle-body:const:" + get_const_key(d);
    CanonBuf b("coax.body.const.v1");
    b.str_view(get_const_key(d));
    b.str_view(hash_type(d->type));
    encode_expr(b, d->expr);
    std::unordered_set<const void *> seen;
    seen.insert(d);
    std::vector<std::string> deps;
    collect_ct_callees_expr(d->expr, seen, &deps);
    std::sort(deps.begin(), deps.end());
    deps.erase(std::unique(deps.begin(), deps.end()), deps.end());
    b.u32((uint32_t)deps.size());
    for (const std::string &dep : deps) b.str_view(dep);
    visiting_body.erase(d);
    std::string h = b.finish();
    const_body.emplace(d, h);
    const_iface.emplace(d, h);
    return h;
  }

  std::string get_const_iface(const ConstDecl *d) {
    auto it = const_iface.find(d);
    if (it != const_iface.end()) return it->second;
    if (visiting_iface.count(d) || visiting_body.count(d)) {
      CanonBuf b("coax.iface.const-head.v1");
      b.str_view(get_const_key(d));
      b.str_view(hash_type(d->type));
      return b.finish();
    }
    return get_const_body(d);
  }

  std::string get_proc_iface(const ProcDecl *p) {
    auto it = proc_iface.find(p);
    if (it != proc_iface.end()) return it->second;
    if (!visiting_iface.insert(p).second) return "cycle:proc:" + get_proc_key(p);
    CanonBuf b("coax.iface.proc.v1");
    b.str_view(get_proc_key(p));
    b.b(p->authority);
    b.b(p->check_unit);
    b.b(p->export_c);
    b.b(p->inline_c);
    b.b(p->foreign);
    b.str(p->bpf_sec);
    b.b(p->bpf_helper);
    b.b(p->bpf_helper_has_id);
    b.u64(p->bpf_helper_id);
    b.b(p->generic);
    b.b(p->refusal_only);
    b.i32(p->old_count);
    b.b(p->effect_present);
    b.b(p->pure_decl);
    b.i32(p->effect_names.count);
    for (int32_t i = 0; i < p->effect_names.count; i++) b.str(p->effect_names[i].name);
    b.i32(p->params.count);
    for (int32_t i = 0; i < p->params.count; i++) {
      b.str(p->params[i].name);
      b.u8(p->params[i].mode);
      b.str_view(hash_type(p->params[i].type));
      encode_type_expr(b, p->params[i].type_expr);
    }
    b.str_view(hash_type(p->ret));
    encode_type_expr(b, p->ret_expr);
    b.i32(p->contracts.count);
    for (int32_t i = 0; i < p->contracts.count; i++) {
      b.b(p->contracts[i].ensures);
      encode_expr(b, p->contracts[i].expr);
    }
    b.b(p->ref_of != nullptr);
    if (p->ref_of) {
      b.str(p->ref_of->module_alias);
      b.str(p->ref_of->name);
      b.b(p->ref_of->has_ulp);
      b.u64(p->ref_of->ulp);
      b.b(p->ref_of->has_abs_tol);
      b.f64(p->ref_of->abs_tol);
      b.b(p->ref_of->has_rel_tol);
      b.f64(p->ref_of->rel_tol);
      b.str_view(p->ref_of->target ? get_proc_key(p->ref_of->target) : "");
    }
    b.b(p->has_stack_bound);
    if (p->has_stack_bound) b.i64(p->stack_bound);
    b.b(p->syscalls_present);
    b.i32(p->syscall_names.count);
    for (int32_t i = 0; i < p->syscall_names.count; i++) b.str(p->syscall_names[i].name);
    b.b(p->no_traps);
    b.b(p->total);
    b.b(p->prove);
    b.i32(p->decreases.count);
    for (int32_t i = 0; i < p->decreases.count; i++) encode_expr(b, p->decreases[i]);
    visiting_iface.erase(p);
    std::string h = b.finish();
    proc_iface.emplace(p, h);
    return h;
  }

  std::string get_proc_body(const ProcDecl *p) {
    auto it = proc_body.find(p);
    if (it != proc_body.end()) return it->second;
    if (!visiting_body.insert(p).second) return "cycle-body:proc:" + get_proc_key(p);
    const std::string iface = get_proc_iface(p);
    CanonBuf b("coax.body.proc.v1");
    b.str_view(iface);
    encode_stmt(b, p->body);
    b.b(p->ref_of && p->ref_of->target);
    if (p->ref_of && p->ref_of->target) b.str_view(get_proc_body(p->ref_of->target));
    std::unordered_set<const void *> seen;
    seen.insert(p);
    std::vector<std::string> run_deps;
    for (int32_t i = 0; i < p->params.count; i++) find_run_sites_type_expr(p->params[i].type_expr, seen, &run_deps);
    find_run_sites_type_expr(p->ret_expr, seen, &run_deps);
    for (const ContractClause &c : p->contracts) find_run_sites_expr(c.expr, seen, &run_deps);
    for (const Expr *d : p->decreases) find_run_sites_expr(d, seen, &run_deps);
    if (p->ref_of && p->ref_of->target) collect_ct_callees_proc(p->ref_of->target, seen, &run_deps);
    find_run_sites_stmt(p->body, seen, &run_deps);
    std::sort(run_deps.begin(), run_deps.end());
    run_deps.erase(std::unique(run_deps.begin(), run_deps.end()), run_deps.end());
    b.u32((uint32_t)run_deps.size());
    for (const std::string &dep : run_deps) b.str_view(dep);
    visiting_body.erase(p);
    std::string h = b.finish();
    proc_body.emplace(p, h);
    return h;
  }

  void compute_check_closures() {
    const size_t n = (size_t)file->checks.count;
    check_own_hash.resize(n);
    check_closure_digest.resize(n);
    for (size_t i = 0; i < n; i++) {
      const CheckDecl *c = file->checks[(int32_t)i];
      CanonBuf own("coax.check-own.v1");
      own.b(c->forall);
      own.b(c->sampled);
      own.u64(c->cases);
      own.b(c->has_seed);
      own.u64(c->seed);
      own.str(c->name);
      own.u64(c->steps);
      own.u64(c->traversal);
      own.i32(c->domains.count);
      for (int32_t d = 0; d < c->domains.count; d++) {
        encode_expr(own, c->domains[d].lo);
        encode_expr(own, c->domains[d].hi);
      }
      if (c->proc) {
        own.u8(1);
        own.i32(c->proc->params.count);
        for (int32_t p = 0; p < c->proc->params.count; p++) {
          own.str(c->proc->params[p].name);
          own.u8(c->proc->params[p].mode);
          own.str_view(hash_type(c->proc->params[p].type));
          encode_type_expr(own, c->proc->params[p].type_expr);
        }
        encode_stmt(own, c->proc->body);
      } else {
        own.u8(0);
      }
      check_own_hash[i] = own.finish();

      std::unordered_set<const void *> visited;
      std::vector<std::string> closure;
      std::function<void(Type)> walk_t;
      std::function<void(const TypeExpr *)> walk_te;
      std::function<void(const Expr *)> walk_e;
      std::function<void(const Stmt *)> walk_s;
      std::function<void(const ProcDecl *)> walk_p;

      walk_t = [&](Type t) {
        if (!t || !visited.insert(t).second) return;
        walk_t(t->physical);
        walk_t(t->elem);
        walk_t(t->sum_error);
        if (t->kind == TypeKind::struct_ && t->struct_decl) {
          const StructDecl *sd = t->struct_decl;
          if (visited.insert(sd).second) {
            closure.push_back("S\t" + get_struct_key(sd) + "\t" + get_struct_iface(sd) + "\t" + get_struct_body(sd));
            for (const Field &f : sd->fields) {
              walk_t(f.type);
              walk_te(f.type_expr);
              walk_e(f.init);
            }
            for (const ContractClause &inv : sd->invariants) walk_e(inv.expr);
          }
        } else if (t->kind == TypeKind::enum_ && t->enum_decl) {
          const EnumDecl *ed = t->enum_decl;
          if (visited.insert(ed).second) {
            closure.push_back("E\t" + get_enum_key(ed) + "\t" + get_enum_iface(ed));
            if (ed->type) walk_t(ed->type->elem);
            walk_te(ed->base_expr);
            for (const EnumMember &m : ed->members) walk_e(m.value);
          }
        } else if (t->kind == TypeKind::union_ && t->union_decl) {
          const UnionDecl *ud = t->union_decl;
          if (visited.insert(ud).second) {
            closure.push_back("U\t" + get_union_key(ud) + "\t" + get_union_iface(ud));
            for (const UnionVariant &v : ud->variants) {
              walk_t(v.type);
              walk_te(v.type_expr);
            }
          }
        }
      };

      walk_te = [&](const TypeExpr *te) {
        for (; te; te = te->elem) walk_e(te->length);
      };

      walk_e = [&](const Expr *e) {
        if (!e || !visited.insert(e).second) return;
        walk_t(e->type);
        walk_t(e->propagate_type);
        walk_te(e->type_expr);
        if (e->proc) walk_p(e->proc);
        if (e->mutation_proc) walk_p(e->mutation_proc);
        if (e->constant && visited.insert(e->constant).second) {
          const ConstDecl *cd = e->constant;
          closure.push_back("C\t" + get_const_key(cd) + "\t" + get_const_iface(cd) + "\t" + get_const_body(cd));
          walk_t(cd->type);
          walk_e(cd->expr);
        }
        walk_e(e->lhs);
        walk_e(e->rhs);
        walk_e(e->third);
        for (const Expr *a : e->args) walk_e(a);
        for (const FieldInit &fi : e->fields) walk_e(fi.value);
      };

      walk_s = [&](const Stmt *s) {
        if (!s) return;
        walk_t(s->type);
        walk_te(s->type_expr);
        walk_e(s->expr);
        walk_e(s->expr2);
        walk_e(s->target);
        for (const Expr *d : s->decreases) walk_e(d);
        for (const ContractClause &inv : s->invariants) walk_e(inv.expr);
        for (const Stmt *ch : s->body) walk_s(ch);
        walk_s(s->then_);
        walk_s(s->else_);
        for (const SwitchCase *arm : s->cases) {
          if (!arm) continue;
          if (arm->binding) walk_t(arm->binding->type);
          walk_e(arm->enum_pattern);
          walk_s(arm->body);
        }
      };

      walk_p = [&](const ProcDecl *p) {
        if (!p || !visited.insert(p).second) return;
        closure.push_back("P\t" + get_proc_key(p) + "\t" + get_proc_iface(p) + "\t" + get_proc_body(p));
        walk_t(p->ret);
        walk_te(p->ret_expr);
        for (const Param &prm : p->params) {
          walk_t(prm.type);
          walk_te(prm.type_expr);
        }
        for (const ContractClause &c : p->contracts) walk_e(c.expr);
        for (const Expr *d : p->decreases) walk_e(d);
        if (p->ref_of && p->ref_of->target) walk_p(p->ref_of->target);
        walk_s(p->body);
      };

      for (int32_t d = 0; d < c->domains.count; d++) {
        walk_e(c->domains[d].lo);
        walk_e(c->domains[d].hi);
      }
      if (c->proc) {
        visited.insert(c->proc);
        for (const Param &prm : c->proc->params) {
          walk_t(prm.type);
          walk_te(prm.type_expr);
        }
        walk_s(c->proc->body);
      }
      std::sort(closure.begin(), closure.end());
      closure.erase(std::unique(closure.begin(), closure.end()), closure.end());
      CanonBuf cb("coax.check-closure.v1");
      cb.str_view(check_own_hash[i]);
      cb.u32((uint32_t)closure.size());
      for (const std::string &row : closure) cb.str_view(row);
      check_closure_digest[i] = cb.finish();
    }
  }

  void build(const File *f) {
    file = f;
    src = f->src;
    for (const EnumDecl *d : f->enums) get_enum_iface(d);
    for (const UnionDecl *d : f->unions) get_union_iface(d);
    for (const StructDecl *d : f->structs) {
      get_struct_iface(d);
      get_struct_body(d);
    }
    for (const StructDecl *d : f->generic_structs) {
      const std::string k = get_gstruct_key(d);
      (void)k;
      std::string sig_h, full_h;
      hash_unit_token_span(d->loc, d->end, &sig_h, &full_h);
      gstruct_iface.emplace(d, full_h);
      gstruct_body.emplace(d, full_h);
    }
    for (const ProcDecl *p : f->procs) get_proc_key(p);
    for (const ProcDecl *p : f->procs) get_proc_iface(p);
    for (const ConstDecl *d : f->constants) get_const_body(d);
    for (const ProcDecl *p : f->procs) get_proc_body(p);
    for (const ProcDecl *p : f->generics) {
      const std::string k = get_gproc_key(p);
      (void)k;
      std::string sig_h, full_h;
      hash_unit_token_span(p->loc, p->end, &sig_h, &full_h);
      gproc_iface.emplace(p, sig_h);
      gproc_body.emplace(p, full_h);
    }
    compute_check_closures();
    built = true;
  }
};

static const File *g_active_table_file = nullptr;
static std::shared_ptr<DeclHashTable> g_active_table;

static std::shared_ptr<DeclHashTable> ensure_decl_table(const File *file) {
  if (g_active_table && g_active_table_file == file && g_active_table->built) return g_active_table;
  auto tbl = std::make_shared<DeclHashTable>();
  tbl->build(file);
  g_active_table_file = file;
  g_active_table = tbl;
  return tbl;
}

static std::string make_check_closure_key(const File *file, const DeclHashTable &tbl, size_t check_idx, uint64_t max_steps) {
  const std::string comp = compiler_hash();
  if (comp.empty() || check_idx >= tbl.check_closure_digest.size()) return "";
  const std::string &closure_dig = tbl.check_closure_digest[check_idx];
  const std::string &own_dig = tbl.check_own_hash[check_idx];
  if (closure_dig.size() != 64 || own_dig.size() != 64) return "";
  const std::string cc_id = cc_toolchain_identity();
  if (cc_id.empty()) return "";

  const CheckDecl *c = file->checks[(int32_t)check_idx];
  const EmitOptions &opts = g_native_opts;
  const uint64_t eff_steps = c->steps ? c->steps : max_steps;
  const uint64_t slot_lim = file->ct_memory ? file->ct_memory->slot_limit : CB_test_slot_limit();
  const uint64_t cont_lim = file->ct_memory ? file->ct_memory->container_limit : CB_test_container_limit();
  const uint64_t str_lim = CB_string_live_limit();

  CanonBuf b("coax.check-verdict.v1");
  b.str_view(comp);
  b.str_view(cc_id);
  b.str_view(native_key());
  b.b(opts.wrapping);
  b.b(opts.development);
  b.i32(opts.profile_identity);
  b.b(file->library);
  b.b(opts.metal);
  b.b(opts.cuda);
  b.b(opts.metal_compute);
  b.b(opts.quantity_device);
  b.b(opts.freestanding);
  b.b(opts.no_float);
  b.b(opts.bpf);
  b.u64(file->run_steps);
  b.u64(opts.run_steps);
  b.b(opts.run_steps_given);
  b.u32(capacity_near_percent());
  b.u64(g_traversal_limit);
  b.i32((int32_t)g_worker_schedule.size());
  for (int w : g_worker_schedule) b.i32((int32_t)w);
  b.u64(eff_steps);
  b.u64(c->steps);
  b.u64(c->traversal);
  b.u64(slot_lim);
  b.u64(cont_lim);
  b.u64(str_lim);
  b.str_view(own_dig);
  b.str_view(closure_dig);
  const std::string h = b.finish();
  return h.size() == 64 ? "cv-" + h : std::string();
}

struct CachedCheckVerdict {
  uint64_t cases = 0, steps = 0, budget = 0;
  bool was_native = false;
  uint64_t delta_slots = 0, delta_containers = 0, delta_strings = 0;
  std::vector<const ProcDecl *> executed;
  std::vector<const ProcDecl *> committed;
};

static bool load_check_verdict(const std::string &dir, const std::string &key, const File *file,
                               const DeclHashTable &tbl, CachedCheckVerdict *out) {
  std::string body;
  if (!read_signed_record(dir, key, "coax.check-verdict.v1", &body)) return false;
  bool got_meta = false;
  CachedCheckVerdict rec;
  std::vector<std::string_view> fields;
  size_t pos = 0;
  while (pos < body.size()) {
    const size_t nl = body.find('\n', pos);
    if (nl == std::string::npos) return false;
    const std::string_view line(body.data() + pos, nl - pos);
    pos = nl + 1;
    if (line.empty()) continue;
    split_tabs(line, &fields);
    if (fields[0] == "meta") {
      if (got_meta || fields.size() != 8) return false;
      uint64_t nat = 0;
      if (!parse_u64_strict(fields[1], &rec.cases) || !parse_u64_strict(fields[2], &rec.steps) ||
          !parse_u64_strict(fields[3], &rec.budget) || !parse_u64_strict(fields[4], &nat) ||
          !parse_u64_strict(fields[5], &rec.delta_slots) || !parse_u64_strict(fields[6], &rec.delta_containers) ||
          !parse_u64_strict(fields[7], &rec.delta_strings) || nat > 1)
        return false;
      rec.was_native = (nat == 1);
      got_meta = true;
    } else if (fields[0] == "exec" || fields[0] == "commit") {
      if (fields.size() != 2) return false;
      std::string pk;
      if (!unescape_field(fields[1], &pk)) return false;
      auto it = tbl.proc_by_key.find(pk);
      if (it == tbl.proc_by_key.end() || !it->second) return false;
      (fields[0] == "commit" ? rec.committed : rec.executed).push_back(it->second);
    } else {
      return false;
    }
  }
  if (!got_meta) return false;
  if (file->ct_memory) {
    const CtMemory &m = *file->ct_memory;
    if (!CB_admit(m.slots, rec.delta_slots, m.slot_limit) ||
        !CB_admit(m.containers, rec.delta_containers, m.container_limit) ||
        !CB_admit(m.string_bytes, rec.delta_strings, CB_string_live_limit()))
      return false;
    if (capacity_near(m.slots + rec.delta_slots, m.slot_limit) ||
        capacity_near(m.containers + rec.delta_containers, m.container_limit) ||
        capacity_near(m.string_bytes + rec.delta_strings, CB_string_live_limit()))
      return false;
  }
  if (rec.budget > 0 && capacity_near(rec.steps, rec.budget)) return false;
  *out = std::move(rec);
  return true;
}

static void store_check_verdict(const std::string &dir, const std::string &key, const DeclHashTable &tbl,
                                uint64_t cases, uint64_t steps, uint64_t budget, bool was_native,
                                uint64_t delta_slots, uint64_t delta_containers, uint64_t delta_strings,
                                const std::vector<const ProcDecl *> &executed,
                                const std::vector<const ProcDecl *> &committed) {
  if (dir.empty() || key.empty() || check_cache_disabled()) return;
  if (budget > 0 && capacity_near(steps, budget)) return;
  std::vector<std::string> proc_keys, com_keys;
  proc_keys.reserve(executed.size());
  com_keys.reserve(committed.size());
  for (const ProcDecl *p : executed) {
    if (!p) continue;
    auto it = tbl.proc_key.find(p);
    if (it == tbl.proc_key.end()) return;
    proc_keys.push_back(it->second);
  }
  for (const ProcDecl *p : committed) {
    if (!p) continue;
    auto it = tbl.proc_key.find(p);
    if (it == tbl.proc_key.end()) return;
    com_keys.push_back(it->second);
  }
  std::sort(proc_keys.begin(), proc_keys.end());
  proc_keys.erase(std::unique(proc_keys.begin(), proc_keys.end()), proc_keys.end());
  std::sort(com_keys.begin(), com_keys.end());
  com_keys.erase(std::unique(com_keys.begin(), com_keys.end()), com_keys.end());

  std::string body = "meta\t" + std::to_string(cases) + "\t" + std::to_string(steps) + "\t" +
                     std::to_string(budget) + "\t" + (was_native ? "1" : "0") + "\t" +
                     std::to_string(delta_slots) + "\t" + std::to_string(delta_containers) + "\t" +
                     std::to_string(delta_strings) + "\n";
  for (const std::string &pk : proc_keys) {
    body += "exec\t" + escape_field(pk) + "\n";
  }
  for (const std::string &ck : com_keys) {
    body += "commit\t" + escape_field(ck) + "\n";
  }
  write_signed_record(dir, key, "coax.check-verdict.v1", body);
}

// ---- Per-Unit Declaration Table & Symbol Read-Set Early Cutoff ----

struct UnitDeclRow {
  std::string kind, name, key, iface_hash, body_hash;
  bool operator<(const UnitDeclRow &o) const {
    if (kind != o.kind) return kind < o.kind;
    if (name != o.name) return name < o.name;
    return key < o.key;
  }
};

struct ExternalReadRow {
  std::string owner_rel, kind, name, key, iface_hash, body_hash;
  bool needs_body = false;
  bool operator<(const ExternalReadRow &o) const {
    if (owner_rel != o.owner_rel) return owner_rel < o.owner_rel;
    if (kind != o.kind) return kind < o.kind;
    if (key != o.key) return key < o.key;
    return (int)needs_body < (int)o.needs_body;
  }
};

static std::string library_options_tag(const EmitOptions &opts, bool include_run, bool run) {
  std::string s = "run_steps=" + std::to_string(opts.run_steps) + " development=" + std::to_string(opts.development) +
                  " wrapping=" + std::to_string(opts.wrapping) + " profile=" + std::to_string(opts.profile_identity) +
                  " metal=" + std::to_string(opts.metal) + " cuda=" + std::to_string(opts.cuda) +
                  " metal_compute=" + std::to_string(opts.metal_compute) + " quantity_device=" + std::to_string(opts.quantity_device) +
                  " lock_syscalls=" + std::to_string(opts.lock_syscalls) + " emit_sandbox=" + std::to_string(!opts.emit_sandbox_dir.empty()) +
                  " sandbox_target=" + opts.sandbox_target +
                  " no_elide=" + std::to_string(trap_elide_disabled());
  if (include_run) {
    s += std::string(run ? " mode=run" : " mode=check") + native_key() +
         (g_check_slots ? " check_slots=" + std::to_string(g_check_slots) : std::string()) +
         (g_traversal_limit ? " traversal=" + std::to_string(g_traversal_limit) : std::string());
  }
  return s;
}

static std::string base_dir_of(const std::string &canonical) {
  const size_t slash = canonical.find_last_of('/');
  return slash == std::string::npos ? std::string() : (slash == 0 ? std::string("/") : canonical.substr(0, slash));
}

static std::string make_unit_decls_key(const Source *src, int32_t at, const EmitOptions &opts, const std::string &compiler,
                                       const std::vector<std::string> &sums, const std::vector<int32_t> &closure) {
  if (compiler.empty()) return "";
  const std::string base = base_dir_of(src->units[(size_t)at]->canonical);
  CanonBuf b("coax.unit-decls-key.v1");
  b.str_view(compiler);
  b.str_view(library_options_tag(opts, false, false));
  b.str_view(tree_path(src->units[(size_t)at]->canonical));
  b.u32((uint32_t)closure.size());
  for (int32_t u : closure) {
    const std::string &sha = (size_t)u < sums.size() ? sums[(size_t)u] : std::string();
    if (sha.empty()) return "";
    b.str_view(fast_lexically_relative(src->units[(size_t)u]->canonical, base));
    b.str_view(sha);
  }
  const std::string h = b.finish();
  return h.size() == 64 ? "ud-" + h : std::string();
}

static std::string make_unit_reads_key(const Source *src, int32_t at, const EmitOptions &opts, const std::string &compiler,
                                       bool run, const std::string &own_sum, const std::vector<int32_t> &closure) {
  if (compiler.empty() || own_sum.empty()) return "";
  const std::string base = base_dir_of(src->units[(size_t)at]->canonical);
  std::unordered_map<int32_t, uint32_t> local_idx;
  for (size_t i = 0; i < closure.size(); i++) local_idx[closure[i]] = (uint32_t)i;

  CanonBuf b("coax.unit-reads-key.v1");
  b.str_view(compiler);
  b.str_view(library_options_tag(opts, true, run));
  b.str_view(tree_path(src->units[(size_t)at]->canonical));
  b.str_view(own_sum);
  b.u32((uint32_t)closure.size());
  for (int32_t u : closure) {
    const SourceUnit &su = *src->units[(size_t)u];
    b.str_view(fast_lexically_relative(su.canonical, base));
    b.str_view(su.module);
    b.b(su.claims);
    b.b(su.authority);
    b.u8(su.script);
    b.str_view(su.script_name);
    b.u32((uint32_t)su.loads.size());
    for (size_t k = 0; k < su.loads.size(); k++) {
      auto it = local_idx.find(su.loads[k]);
      b.u32(it == local_idx.end() ? UINT32_MAX : it->second);
      b.b(k < su.check_loads.size() && su.check_loads[k]);
    }
    b.u32((uint32_t)su.aliases.size());
    for (const auto &al : su.aliases) {
      b.str_view(al.name);
      auto it = local_idx.find(al.target);
      b.u32(it == local_idx.end() ? UINT32_MAX : it->second);
    }
    b.u32((uint32_t)su.exports.size());
    for (const auto &ex : su.exports) b.str_view(ex.name);
  }
  const std::string h = b.finish();
  return h.size() == 64 ? "ur-" + h : std::string();
}

static std::vector<UnitDeclRow> collect_own_unit_decls(const File *file, DeclHashTable &tbl, int32_t unit_idx) {
  std::vector<UnitDeclRow> rows;
  const Source *src = file->src;
  auto owned = [&](Loc loc) { return source_unit_index(src, loc) == unit_idx; };
  for (const StructDecl *d : file->structs) {
    if (!d->origin && !is_builtin_meta_struct(d) && owned(d->loc))
      rows.push_back({"struct", to_std(d->name), tbl.get_struct_key(d), tbl.get_struct_iface(d), tbl.get_struct_body(d)});
  }
  for (const StructDecl *d : file->generic_structs) {
    if (owned(d->loc))
      rows.push_back({"gstruct", to_std(d->name), tbl.get_gstruct_key(d), tbl.gstruct_iface[d], tbl.gstruct_body[d]});
  }
  for (const EnumDecl *d : file->enums) {
    if (owned(d->loc)) {
      const std::string h = tbl.get_enum_iface(d);
      rows.push_back({"enum", to_std(d->name), tbl.get_enum_key(d), h, h});
    }
  }
  for (const UnionDecl *d : file->unions) {
    if (owned(d->loc)) {
      const std::string h = tbl.get_union_iface(d);
      rows.push_back({"union", to_std(d->name), tbl.get_union_key(d), h, h});
    }
  }
  for (const ConstDecl *d : file->constants) {
    if (owned(d->loc))
      rows.push_back({"const", to_std(d->name), tbl.get_const_key(d), tbl.get_const_iface(d), tbl.get_const_body(d)});
  }
  for (const ProcDecl *p : file->procs) {
    if (!p->origin && owned(p->loc))
      rows.push_back({"proc", to_std(p->name), tbl.get_proc_key(p), tbl.get_proc_iface(p), tbl.get_proc_body(p)});
  }
  for (const ProcDecl *p : file->generics) {
    if (owned(p->loc))
      rows.push_back({"gproc", to_std(p->name), tbl.get_gproc_key(p), tbl.gproc_iface[p], tbl.gproc_body[p]});
  }
  std::sort(rows.begin(), rows.end());
  return rows;
}

static std::string serialize_unit_decls(const std::vector<UnitDeclRow> &rows) {
  std::string out;
  out.reserve(rows.size() * 192);
  for (const UnitDeclRow &r : rows) {
    out += "decl\t" + escape_field(r.kind) + "\t" + escape_field(r.name) + "\t" + escape_field(r.key) + "\t" +
           r.iface_hash + "\t" + r.body_hash + "\n";
  }
  return out;
}

static bool parse_unit_decls(const std::string &body, std::vector<UnitDeclRow> *rows_out) {
  rows_out->clear();
  std::vector<std::string_view> fields;
  size_t pos = 0;
  while (pos < body.size()) {
    const size_t nl = body.find('\n', pos);
    if (nl == std::string::npos) return false;
    const std::string_view line(body.data() + pos, nl - pos);
    pos = nl + 1;
    if (line.empty()) continue;
    split_tabs(line, &fields);
    if (fields.size() != 6 || fields[0] != "decl") return false;
    UnitDeclRow r;
    if (!unescape_field(fields[1], &r.kind) || !unescape_field(fields[2], &r.name) || !unescape_field(fields[3], &r.key))
      return false;
    if (!is_hex64(fields[4]) || !is_hex64(fields[5])) return false;
    r.iface_hash.assign(fields[4].data(), 64);
    r.body_hash.assign(fields[5].data(), 64);
    rows_out->push_back(std::move(r));
  }
  return true;
}

static std::string compute_unit_tokens_sum(const SourceUnit &su) {
  if (su.lexed && !su.lexed->token_sum.empty()) return su.lexed->token_sum;
  if (!su.lexed) return "";
  std::string bytes;
  const UnitLex &lx = *su.lexed;
  for (const UnitToken &v : lx.tokens) {
    if ((Tok)v.kind == Tok::eof) continue;
    Token t;
    t.kind = (Tok)v.kind;
    t.text = {su.text.data() + v.text, v.count};
    t.int_value = v.int_value;
    t.float_value = v.float_value;
    t.float_bits = v.float_bits;
    if (v.decoded >= 0) t.string_value = {lx.decoded.data() + v.decoded, v.decoded_count};
    ReuseIndex::put(bytes, t);
  }
  return debug_source_hash("coax.unit-tokens.v1\n" + bytes);
}

static void collect_unit_spelled_idents(const SourceUnit &su, std::set<std::string> *idents) {
  if (!su.lexed) return;
  for (const UnitToken &ut : su.lexed->tokens) {
    if ((Tok)ut.kind == Tok::ident && ut.count > 0) {
      idents->emplace(su.text.data() + ut.text, (size_t)ut.count);
    }
  }
}

static void record_standalone_unit_manifests(const File *file, const EmitOptions &opts, bool run) {
  if (check_cache_disabled() || !file || !file->src || file->src->units.empty() || !file->src->generated.empty()) return;
  const std::string dir = library_cache_dir();
  const std::string comp = compiler_hash();
  if (dir.empty() || comp.empty()) return;

  const Source *src = file->src;
  const size_t n = src->units.size();
  std::vector<std::string> sums(n);
  for (size_t i = 0; i < n; i++) {
    sums[i] = compute_unit_tokens_sum(*src->units[i]);
    if (sums[i].empty()) return;
  }
  const std::vector<int32_t> closure = library_closure(src, 0);
  auto tbl = ensure_decl_table(file);

  const std::vector<UnitDeclRow> own_decls = collect_own_unit_decls(file, *tbl, 0);
  const std::string own_decls_text = serialize_unit_decls(own_decls);
  const std::string ud_key = make_unit_decls_key(src, 0, opts, comp, sums, closure);
  if (!ud_key.empty()) {
    write_signed_record(dir, ud_key, "coax.unit-decls.v1", own_decls_text);
  }
  if (closure.size() < 2) return;

  const std::string base = base_dir_of(src->units[0]->canonical);
  auto rel_of = [&](int32_t u) -> std::string {
    return fast_lexically_relative(src->units[(size_t)u]->canonical, base);
  };

  bool unit0_checks_effects = file->has_transactions || file->has_contracts || file->has_verification_contracts;
  bool unit0_checks_stack = file->has_verification_contracts || opts.lock_syscalls || !opts.emit_sandbox_dir.empty() || file->has_sandbox_strict;
  for (const auto &su : src->units) {
    if (su && su->module == "coax.sys.capabilities") unit0_checks_stack = true;
  }
  for (const ProcDecl *p : file->procs) {
    const ProcDecl *bp = p->origin ? p->origin : p;
    if (source_unit_index(src, bp->loc) == 0) {
      if (p->effect_present || p->pure_decl || p->ref_of != nullptr) unit0_checks_effects = true;
      if (p->has_stack_bound && !p->foreign) unit0_checks_stack = true;
    }
  }

  std::map<std::pair<std::string, std::string>, ExternalReadRow> ext_map;
  std::set<std::string> spelled;
  collect_unit_spelled_idents(*src->units[0], &spelled);

  auto record_ext = [&](int32_t owner_u, const std::string &kind, const std::string &name,
                        const std::string &dkey, const std::string &iface_h, const std::string &body_h, bool need_body) {
    if (owner_u <= 0 || (size_t)owner_u >= n) return;
    const std::string rel = rel_of(owner_u);
    auto &slot = ext_map[{rel, kind + "\x1f" + dkey}];
    if (slot.key.empty()) {
      slot = {rel, kind, name, dkey, iface_h, body_h, need_body};
    } else if (need_body) {
      slot.needs_body = true;
    }
  };

  std::unordered_set<const void *> visited_sig, visited_exec;
  std::function<void(Type, bool)> walk_t;
  std::function<void(const TypeExpr *, bool)> walk_te;
  std::function<void(const Expr *, bool)> walk_e;
  std::function<void(const Stmt *, bool)> walk_s;
  std::function<void(const ProcDecl *, bool)> touch_proc;

  walk_t = [&](Type t, bool exec_ctx) {
    if (!t) return;
    auto &vis = exec_ctx ? visited_exec : visited_sig;
    if (!vis.insert(t).second) return;
    walk_t(t->physical, exec_ctx);
    walk_t(t->elem, exec_ctx);
    walk_t(t->sum_error, exec_ctx);
    if (t->kind == TypeKind::struct_ && t->struct_decl) {
      const StructDecl *sd = t->struct_decl;
      if (sd->origin) {
        const StructDecl *orig = sd->origin;
        const int32_t ou = source_unit_index(src, orig->loc);
        if (ou > 0) {
          record_ext(ou, "gstruct", to_std(orig->name), tbl->get_gstruct_key(orig),
                     tbl->gstruct_iface[orig], tbl->gstruct_body[orig], true);
          collect_unit_spelled_idents(*src->units[(size_t)ou], &spelled);
        }
        for (const Field &f : sd->fields) {
          walk_t(f.type, exec_ctx);
          walk_te(f.type_expr, exec_ctx);
          walk_e(f.init, true);
        }
        for (const ContractClause &inv : sd->invariants) walk_e(inv.expr, true);
      } else if (!is_builtin_meta_struct(sd)) {
        const int32_t ou = source_unit_index(src, sd->loc);
        if (ou > 0) {
          bool init_has_calls = sd->invariants.count > 0;
          for (const Field &f : sd->fields) if (f.init) init_has_calls = true;
          record_ext(ou, "struct", to_std(sd->name), tbl->get_struct_key(sd),
                     tbl->get_struct_iface(sd), tbl->get_struct_body(sd), exec_ctx || init_has_calls);
        }
        for (const Field &f : sd->fields) {
          walk_t(f.type, exec_ctx);
          walk_te(f.type_expr, exec_ctx);
          if (f.init) walk_e(f.init, true);
        }
        for (const ContractClause &inv : sd->invariants) walk_e(inv.expr, true);
      }
    } else if (t->kind == TypeKind::enum_ && t->enum_decl) {
      const EnumDecl *ed = t->enum_decl;
      const int32_t ou = source_unit_index(src, ed->loc);
      const std::string h = tbl->get_enum_iface(ed);
      if (ou > 0) record_ext(ou, "enum", to_std(ed->name), tbl->get_enum_key(ed), h, h, false);
      if (ed->type) walk_t(ed->type->elem, exec_ctx);
      walk_te(ed->base_expr, exec_ctx);
      for (const EnumMember &m : ed->members) walk_e(m.value, true);
    } else if (t->kind == TypeKind::union_ && t->union_decl) {
      const UnionDecl *ud = t->union_decl;
      const int32_t ou = source_unit_index(src, ud->loc);
      const std::string h = tbl->get_union_iface(ud);
      if (ou > 0) record_ext(ou, "union", to_std(ud->name), tbl->get_union_key(ud), h, h, false);
      for (const UnionVariant &v : ud->variants) {
        walk_t(v.type, exec_ctx);
        walk_te(v.type_expr, exec_ctx);
      }
    }
  };

  walk_te = [&](const TypeExpr *te, bool) {
    for (; te; te = te->elem) if (te->length) walk_e(te->length, true);
  };

  touch_proc = [&](const ProcDecl *p, bool exec_ctx) {
    if (!p) return;
    if (p->origin) {
      const ProcDecl *orig = p->origin;
      const int32_t ou = source_unit_index(src, orig->loc);
      if (ou > 0) {
        record_ext(ou, "gproc", to_std(orig->name), tbl->get_gproc_key(orig),
                   tbl->gproc_iface[orig], tbl->gproc_body[orig], true);
        collect_unit_spelled_idents(*src->units[(size_t)ou], &spelled);
      }
      auto &vis = exec_ctx ? visited_exec : visited_sig;
      if (vis.insert(p).second) {
        walk_t(p->ret, exec_ctx);
        walk_te(p->ret_expr, exec_ctx);
        for (const Param &prm : p->params) {
          walk_t(prm.type, exec_ctx);
          walk_te(prm.type_expr, exec_ctx);
        }
        for (const ContractClause &c : p->contracts) walk_e(c.expr, exec_ctx);
        for (const Expr *d : p->decreases) walk_e(d, exec_ctx);
        walk_s(p->body, exec_ctx);
      }
      return;
    }
    const int32_t ou = source_unit_index(src, p->loc);
    const bool body_influences_caller = exec_ctx || p->inline_c || has_borrowed_type(p->ret) ||
                                        unit0_checks_stack || file->has_prove ||
                                        (unit0_checks_effects && !p->effect_present && !p->pure_decl);
    if (ou > 0) {
      record_ext(ou, "proc", to_std(p->name), tbl->get_proc_key(p),
                 tbl->get_proc_iface(p), tbl->get_proc_body(p), body_influences_caller);
    }
    walk_t(p->ret, exec_ctx);
    walk_te(p->ret_expr, exec_ctx);
    for (const Param &prm : p->params) {
      walk_t(prm.type, exec_ctx);
      walk_te(prm.type_expr, exec_ctx);
    }
    if (p->ref_of && p->ref_of->target) touch_proc(p->ref_of->target, true);
    if (ou == 0 || body_influences_caller) {
      auto &vis = body_influences_caller ? visited_exec : visited_sig;
      if (vis.insert(p).second) {
        for (const ContractClause &c : p->contracts) walk_e(c.expr, body_influences_caller);
        for (const Expr *d : p->decreases) walk_e(d, body_influences_caller);
        walk_s(p->body, body_influences_caller);
      }
    }
  };

  walk_e = [&](const Expr *e, bool exec_ctx) {
    if (!e) return;
    const bool sub_exec = exec_ctx || e->kind == ExprKind::run;
    auto &vis = sub_exec ? visited_exec : visited_sig;
    if (!vis.insert(e).second) return;
    walk_t(e->type, sub_exec);
    walk_t(e->propagate_type, sub_exec);
    walk_te(e->type_expr, sub_exec);
    if (e->proc) touch_proc(e->proc, sub_exec);
    if (e->mutation_proc) touch_proc(e->mutation_proc, sub_exec);
    if (e->constant) {
      const ConstDecl *cd = e->constant;
      const int32_t ou = source_unit_index(src, cd->loc);
      if (ou > 0) {
        record_ext(ou, "const", to_std(cd->name), tbl->get_const_key(cd),
                   tbl->get_const_iface(cd), tbl->get_const_body(cd), true);
      }
      if (visited_exec.insert(cd).second) {
        walk_t(cd->type, true);
        walk_e(cd->expr, true);
      }
    }
    walk_e(e->lhs, sub_exec);
    walk_e(e->rhs, sub_exec);
    walk_e(e->third, sub_exec);
    for (const Expr *a : e->args) walk_e(a, sub_exec);
    for (const FieldInit &fi : e->fields) walk_e(fi.value, sub_exec);
  };

  walk_s = [&](const Stmt *s, bool exec_ctx) {
    if (!s) return;
    walk_t(s->type, exec_ctx);
    walk_te(s->type_expr, exec_ctx);
    walk_e(s->expr, exec_ctx);
    walk_e(s->expr2, exec_ctx);
    walk_e(s->target, exec_ctx);
    for (const Expr *d : s->decreases) walk_e(d, exec_ctx);
    for (const ContractClause &inv : s->invariants) walk_e(inv.expr, exec_ctx);
    for (const Stmt *ch : s->body) walk_s(ch, exec_ctx);
    walk_s(s->then_, exec_ctx);
    walk_s(s->else_, exec_ctx);
    for (const SwitchCase *arm : s->cases) {
      if (!arm) continue;
      if (arm->binding) walk_t(arm->binding->type, exec_ctx);
      walk_e(arm->enum_pattern, exec_ctx);
      walk_s(arm->body, exec_ctx);
    }
  };

  for (const StructDecl *d : file->structs) {
    if (!d->origin && source_unit_index(src, d->loc) == 0) walk_t(d->type, false);
  }
  for (const EnumDecl *d : file->enums) {
    if (source_unit_index(src, d->loc) == 0 && d->type) walk_t(d->type, false);
  }
  for (const UnionDecl *d : file->unions) {
    if (source_unit_index(src, d->loc) == 0 && d->type) walk_t(d->type, false);
  }
  for (const ConstDecl *d : file->constants) {
    if (source_unit_index(src, d->loc) == 0) {
      walk_t(d->type, true);
      walk_e(d->expr, true);
    }
  }
  for (const ProcDecl *p : file->procs) {
    if (!p->origin && source_unit_index(src, p->loc) == 0) touch_proc(p, false);
  }
  for (const Expr *a : file->assertions) {
    if (source_unit_index(src, a->loc) == 0) walk_e(a, true);
  }
  for (const CheckDecl *c : file->checks) {
    if (source_unit_index(src, c->loc) != 0) continue;
    for (int32_t d = 0; d < c->domains.count; d++) {
      walk_e(c->domains[d].lo, true);
      walk_e(c->domains[d].hi, true);
    }
    if (c->proc) {
      for (const Param &prm : c->proc->params) {
        walk_t(prm.type, run);
        walk_te(prm.type_expr, run);
      }
      walk_s(c->proc->body, run);
    }
  }

  // Also capture external constants folded in-place by check() (untyped
  // constants and generic value type arguments such as `Pile(int, LIMIT)`).
  for (const ConstDecl *cd : file->constants) {
    const int32_t ou = source_unit_index(src, cd->loc);
    if (ou > 0 && spelled.count(to_std(cd->name))) {
      record_ext(ou, "const", to_std(cd->name), tbl->get_const_key(cd),
                 tbl->get_const_iface(cd), tbl->get_const_body(cd), true);
    }
  }

  std::map<std::pair<std::string, std::string>, uint32_t> overload_counts;
  for (size_t u = 1; u < n; u++) {
    const std::string rel = rel_of((int32_t)u);
    std::vector<UnitDeclRow> dep_rows = collect_own_unit_decls(file, *tbl, (int32_t)u);
    for (const UnitDeclRow &dr : dep_rows) {
      if (spelled.count(dr.name)) overload_counts[{rel, dr.name}]++;
    }
  }

  std::vector<ExternalReadRow> reads;
  reads.reserve(ext_map.size());
  for (auto &[_, r] : ext_map) reads.push_back(std::move(r));
  std::sort(reads.begin(), reads.end());

  const std::string own_decl_digest = debug_source_hash("coax.own-decls.v1\n" + own_decls_text);
  if (own_decl_digest.size() != 64) return;

  std::string manifest = "own_digest\t" + own_decl_digest + "\n";
  for (int32_t u : closure) {
    if (u == 0) continue;
    manifest += "unit\t" + escape_field(rel_of(u)) + "\t" + sums[(size_t)u] + "\n";
  }
  for (const std::string &id : spelled) {
    manifest += "ident\t" + escape_field(id) + "\n";
  }
  for (const auto &[rk, cnt] : overload_counts) {
    manifest += "bindings\t" + escape_field(rk.first) + "\t" + escape_field(rk.second) + "\t" + std::to_string(cnt) + "\n";
  }
  for (const ExternalReadRow &r : reads) {
    manifest += "read\t" + escape_field(r.owner_rel) + "\t" + escape_field(r.kind) + "\t" + escape_field(r.name) + "\t" +
                escape_field(r.key) + "\t" + r.iface_hash + "\t" + (r.needs_body ? "1" : "0") + "\t" +
                (r.needs_body ? r.body_hash : std::string("-")) + "\n";
  }
  for (const UnitDeclRow &dr : own_decls) {
    manifest += "own_decl\t" + escape_field(dr.kind) + "\t" + escape_field(dr.name) + "\t" + escape_field(dr.key) + "\t" +
                dr.iface_hash + "\t" + dr.body_hash + "\n";
  }

  const std::string ur_key = make_unit_reads_key(src, 0, opts, comp, run, sums[0], closure);
  if (!ur_key.empty()) {
    write_signed_record(dir, ur_key, "coax.unit-reads.v1", manifest);
  }
}

static bool try_unit_reads_cutoff(const Source *src, int32_t at, const EmitOptions &opts, const std::string &compiler,
                                  bool run, const std::string &dir, const std::vector<std::string> &sums,
                                  const std::vector<int32_t> &closure, const std::string &exact_lib_key,
                                  const std::map<std::string, bool> &verdicts) {
  if (dir.empty() || compiler.empty() || closure.size() < 2 || check_cache_disabled()) return false;
  if ((size_t)at >= sums.size() || sums[(size_t)at].empty()) return false;

  const std::string ur_key = make_unit_reads_key(src, at, opts, compiler, run, sums[(size_t)at], closure);
  std::string body;
  if (!read_signed_record(dir, ur_key, "coax.unit-reads.v1", &body)) return false;

  std::string own_digest;
  std::map<std::string, std::string> recorded_unit_sums;
  std::set<std::string> spelled;
  std::map<std::pair<std::string, std::string>, uint32_t> expected_bindings;
  std::vector<ExternalReadRow> reads;
  std::vector<UnitDeclRow> own_decls;

  std::vector<std::string_view> fields;
  size_t pos = 0;
  while (pos < body.size()) {
    const size_t nl = body.find('\n', pos);
    if (nl == std::string::npos) return false;
    const std::string_view line(body.data() + pos, nl - pos);
    pos = nl + 1;
    if (line.empty()) continue;
    split_tabs(line, &fields);
    if (fields[0] == "own_digest") {
      if (fields.size() != 2 || !is_hex64(fields[1])) return false;
      own_digest.assign(fields[1].data(), 64);
    } else if (fields[0] == "unit") {
      std::string rel;
      if (fields.size() != 3 || !unescape_field(fields[1], &rel) || !is_hex64(fields[2])) return false;
      recorded_unit_sums[rel] = std::string(fields[2]);
    } else if (fields[0] == "ident") {
      std::string id;
      if (fields.size() != 2 || !unescape_field(fields[1], &id)) return false;
      spelled.insert(std::move(id));
    } else if (fields[0] == "bindings") {
      std::string rel, id;
      uint64_t cnt = 0;
      if (fields.size() != 4 || !unescape_field(fields[1], &rel) || !unescape_field(fields[2], &id) ||
          !parse_u64_strict(fields[3], &cnt))
        return false;
      expected_bindings[{rel, id}] = (uint32_t)cnt;
    } else if (fields[0] == "read") {
      if (fields.size() != 8) return false;
      ExternalReadRow r;
      uint64_t nb = 0;
      if (!unescape_field(fields[1], &r.owner_rel) || !unescape_field(fields[2], &r.kind) ||
          !unescape_field(fields[3], &r.name) || !unescape_field(fields[4], &r.key) ||
          !is_hex64(fields[5]) || !parse_u64_strict(fields[6], &nb) || nb > 1)
        return false;
      r.iface_hash.assign(fields[5].data(), 64);
      r.needs_body = (nb == 1);
      if (r.needs_body) {
        if (!is_hex64(fields[7])) return false;
        r.body_hash.assign(fields[7].data(), 64);
      }
      reads.push_back(std::move(r));
    } else if (fields[0] == "own_decl") {
      if (fields.size() != 6) return false;
      UnitDeclRow dr;
      if (!unescape_field(fields[1], &dr.kind) || !unescape_field(fields[2], &dr.name) ||
          !unescape_field(fields[3], &dr.key) || !is_hex64(fields[4]) || !is_hex64(fields[5]))
        return false;
      dr.iface_hash.assign(fields[4].data(), 64);
      dr.body_hash.assign(fields[5].data(), 64);
      own_decls.push_back(std::move(dr));
    } else {
      return false;
    }
  }

  const std::string own_decls_text = serialize_unit_decls(own_decls);
  if (own_digest.empty() || debug_source_hash("coax.own-decls.v1\n" + own_decls_text) != own_digest) return false;

  const std::string base = base_dir_of(src->units[(size_t)at]->canonical);
  std::map<std::string, int32_t> rel_to_unit;
  for (int32_t u : closure) {
    if (u == at) continue;
    rel_to_unit[fast_lexically_relative(src->units[(size_t)u]->canonical, base)] = u;
  }
  if (rel_to_unit.size() != recorded_unit_sums.size()) return false;

  struct LoadedUnitTable {
    std::map<std::pair<std::string, std::string>, UnitDeclRow> by_kind_key;
    std::map<std::string, uint32_t> name_counts;
  };
  std::map<std::string, LoadedUnitTable> changed_tables;

  for (const auto &[rel, u] : rel_to_unit) {
    auto rec_it = recorded_unit_sums.find(rel);
    if (rec_it == recorded_unit_sums.end()) return false;
    const std::string &cur_sum = (size_t)u < sums.size() ? sums[(size_t)u] : std::string();
    if (cur_sum.empty()) return false;
    if (cur_sum == rec_it->second) continue;

    const std::string vkey = src->units[(size_t)u]->canonical + (run ? "\nrun" : "");
    auto vit = verdicts.find(vkey);
    if (vit == verdicts.end() || !vit->second) return false;

    const std::vector<int32_t> dep_closure = library_closure(src, u);
    const std::string dep_ud_key = make_unit_decls_key(src, u, opts, compiler, sums, dep_closure);
    std::string dep_body;
    if (!read_signed_record(dir, dep_ud_key, "coax.unit-decls.v1", &dep_body)) return false;
    std::vector<UnitDeclRow> dep_rows;
    if (!parse_unit_decls(dep_body, &dep_rows)) return false;

    LoadedUnitTable lut;
    for (const UnitDeclRow &dr : dep_rows) {
      lut.name_counts[dr.name]++;
      lut.by_kind_key[{dr.kind, dr.key}] = dr;
    }
    for (const std::string &id : spelled) {
      const auto exp_it = expected_bindings.find({rel, id});
      const uint32_t exp_cnt = exp_it == expected_bindings.end() ? 0u : exp_it->second;
      const auto act_it = lut.name_counts.find(id);
      const uint32_t act_cnt = act_it == lut.name_counts.end() ? 0u : act_it->second;
      if (act_cnt != exp_cnt) return false;
    }
    changed_tables.emplace(rel, std::move(lut));
  }

  for (const ExternalReadRow &r : reads) {
    auto cit = changed_tables.find(r.owner_rel);
    if (cit == changed_tables.end()) continue;
    auto dit = cit->second.by_kind_key.find({r.kind, r.key});
    if (dit == cit->second.by_kind_key.end()) return false;
    if (dit->second.iface_hash != r.iface_hash) return false;
    if (r.needs_body && dit->second.body_hash != r.body_hash) return false;
  }

  const std::string new_ud_key = make_unit_decls_key(src, at, opts, compiler, sums, closure);
  if (!new_ud_key.empty()) {
    write_signed_record(dir, new_ud_key, "coax.unit-decls.v1", own_decls_text);
  }
  if (!exact_lib_key.empty()) {
    cache_record(dir, exact_lib_key, "checks\n");
  }
  return true;
}

}  // namespace cutoff_detail
#endif

static void cutoff_snapshot_file(const File *file) {
#ifndef COAX_BOOTSTRAP_IMPORTER
  if (check_cache_disabled() || !file || !file->src) return;
  auto tbl = std::make_shared<cutoff_detail::DeclHashTable>();
  tbl->build(file);
  cutoff_detail::g_active_table_file = file;
  cutoff_detail::g_active_table = std::move(tbl);
#else
  (void)file;
#endif
}

static void cutoff_prefill_checks(File *file, uint64_t max_steps, const std::vector<bool> &selected,
                                  std::vector<PassedCheck> *passed_out, std::vector<std::string> *keys_out) {
  const size_t n = (size_t)file->checks.count;
  keys_out->assign(n, std::string());
  if (passed_out->size() != n) passed_out->assign(n, PassedCheck{});
#ifndef COAX_BOOTSTRAP_IMPORTER
  if (check_cache_disabled() || !g_evidence.path.empty() || native_mode() == NativeMode::compare || n == 0) return;
  const std::string dir = library_cache_dir();
  if (dir.empty()) return;
  auto tbl = cutoff_detail::ensure_decl_table(file);
  const std::unordered_set<const ProcDecl *> proc_set(file->procs.begin(), file->procs.end());
  for (size_t i = 0; i < n; i++) {
    if (i < selected.size() && !selected[i]) continue;
    (*keys_out)[i] = cutoff_detail::make_check_closure_key(file, *tbl, i, max_steps);
    if ((*passed_out)[i].passed || (*keys_out)[i].empty()) continue;
    cutoff_detail::CachedCheckVerdict rec;
    if (!cutoff_detail::load_check_verdict(dir, (*keys_out)[i], file, *tbl, &rec)) continue;
    if (rec.budget && capacity_near(rec.steps, rec.budget)) continue;
    if (file->ct_memory) {
      CtMemory &m = *file->ct_memory;
      if (m.slots + rec.delta_slots > m.slot_limit || capacity_near(m.slots + rec.delta_slots, m.slot_limit) ||
          m.containers + rec.delta_containers > m.container_limit || capacity_near(m.containers + rec.delta_containers, m.container_limit) ||
          m.string_bytes + rec.delta_strings > CB_string_live_limit() || capacity_near(m.string_bytes + rec.delta_strings, CB_string_live_limit()))
        continue;
      m.peak_slots = std::max(m.peak_slots, m.slots + rec.delta_slots);
      m.peak_containers = std::max(m.peak_containers, m.containers + rec.delta_containers);
      m.string_peak_bytes = std::max(m.string_peak_bytes, m.string_bytes + rec.delta_strings);
    }
    PassedCheck &pc = (*passed_out)[i];
    pc.passed = true;
    pc.reused = true;
    pc.native = rec.was_native;
    pc.cases = rec.cases;
    pc.steps = rec.steps;
    pc.budget = rec.budget;
    pc.seconds = 0;
    for (const ProcDecl *p : rec.executed) {
      if (proc_set.count(p)) pc.executed.push_back(p);
    }
    for (const ProcDecl *p : rec.committed) {
      if (proc_set.count(p)) pc.committed.push_back(p);
    }
    g_check_reuse.reused++;
  }
#else
  (void)max_steps;
  (void)selected;
#endif
}

static void cutoff_parallel_lookup(File *file, uint64_t max_steps, uint64_t start_slots, uint64_t start_containers,
                                   uint64_t start_strings, uint64_t report_magic, size_t report_fields,
                                   std::vector<bool> *prefilled, std::vector<std::vector<uint64_t>> *reports,
                                   std::vector<std::string> *keys_out) {
  const size_t n = (size_t)file->checks.count;
  keys_out->assign(n, std::string());
#ifndef COAX_BOOTSTRAP_IMPORTER
  if (check_cache_disabled() || !g_evidence.path.empty() || native_mode() == NativeMode::compare || n == 0) return;
  const std::string dir = library_cache_dir();
  if (dir.empty()) return;
  auto tbl = cutoff_detail::ensure_decl_table(file);
  for (size_t i = 0; i < n; i++) {
    (*keys_out)[i] = cutoff_detail::make_check_closure_key(file, *tbl, i, max_steps);
    if ((*prefilled)[i] || (*keys_out)[i].empty()) continue;
    cutoff_detail::CachedCheckVerdict rec;
    if (!cutoff_detail::load_check_verdict(dir, (*keys_out)[i], file, *tbl, &rec)) continue;
    if (rec.budget && capacity_near(rec.steps, rec.budget)) continue;
    if (file->ct_memory) {
      const CtMemory &m = *file->ct_memory;
      if (start_slots + rec.delta_slots > m.slot_limit || capacity_near(start_slots + rec.delta_slots, m.slot_limit) ||
          start_containers + rec.delta_containers > m.container_limit || capacity_near(start_containers + rec.delta_containers, m.container_limit) ||
          start_strings + rec.delta_strings > CB_string_live_limit() || capacity_near(start_strings + rec.delta_strings, CB_string_live_limit()))
        continue;
    }
    std::vector<uint64_t> rep(report_fields + rec.executed.size() + rec.committed.size(), 0);
    rep[0] = report_magic;
    rep[1] = 1;  // PASSED
    rep[2] = rec.steps;
    rep[3] = rec.cases;
    rep[4] = rec.budget;
    rep[5] = 0;  // SECONDS
    rep[6] = start_slots + rec.delta_slots;
    rep[7] = start_containers + rec.delta_containers;
    rep[8] = start_strings + rec.delta_strings;
    rep[9] = start_slots;
    rep[10] = start_containers;
    rep[11] = start_strings;
    rep[15] = rec.executed.size();
    rep[16] = rec.committed.size();
    for (size_t k = 0; k < rec.executed.size(); k++) rep[report_fields + k] = (uint64_t)(uintptr_t)rec.executed[k];
    for (size_t k = 0; k < rec.committed.size(); k++) rep[report_fields + rec.executed.size() + k] = (uint64_t)(uintptr_t)rec.committed[k];
    (*reports)[i] = std::move(rep);
    (*prefilled)[i] = true;
    g_check_reuse.reused++;
  }
#else
  (void)max_steps; (void)start_slots; (void)start_containers; (void)start_strings;
  (void)report_magic; (void)report_fields; (void)prefilled; (void)reports;
#endif
}

static void cutoff_save_check_verdict(const File *file, const std::string &key, uint64_t cases, uint64_t steps,
                                      uint64_t budget, bool was_native, uint64_t delta_slots, uint64_t delta_containers,
                                      uint64_t delta_strings, const std::vector<const ProcDecl *> &executed,
                                      const std::vector<const ProcDecl *> &committed) {
#ifndef COAX_BOOTSTRAP_IMPORTER
  if (check_cache_disabled() || key.empty() || !g_evidence.path.empty() || native_mode() == NativeMode::compare) return;
  const std::string dir = library_cache_dir();
  if (dir.empty()) return;
  auto tbl = cutoff_detail::ensure_decl_table(file);
  cutoff_detail::store_check_verdict(dir, key, *tbl, cases, steps, budget, was_native,
                                     delta_slots, delta_containers, delta_strings, executed, committed);
#else
  (void)file; (void)key; (void)cases; (void)steps; (void)budget; (void)was_native;
  (void)delta_slots; (void)delta_containers; (void)delta_strings; (void)executed; (void)committed;
#endif
}

static void cutoff_record_standalone_unit(const File *file, const EmitOptions &opts, bool run) {
#ifndef COAX_BOOTSTRAP_IMPORTER
  cutoff_detail::record_standalone_unit_manifests(file, opts, run);
#else
  (void)file; (void)opts; (void)run;
#endif
}

static bool cutoff_try_library_reads(const Source *src, int32_t at, const EmitOptions &opts, const std::string &compiler,
                                     bool run, const std::string &dir, const std::vector<std::string> &sums,
                                     const std::vector<int32_t> &closure, const std::string &exact_lib_key,
                                     const std::map<std::string, bool> &verdicts) {
#ifndef COAX_BOOTSTRAP_IMPORTER
  return cutoff_detail::try_unit_reads_cutoff(src, at, opts, compiler, run, dir, sums, closure, exact_lib_key, verdicts);
#else
  (void)src; (void)at; (void)opts; (void)compiler; (void)run; (void)dir;
  (void)sums; (void)closure; (void)exact_lib_key; (void)verdicts;
  return false;
#endif
}

static std::string cutoff_prove_verdict_key(const File *file, const ProcDecl *root_p, const EmitOptions &opts) {
#ifndef COAX_BOOTSTRAP_IMPORTER
  if (check_cache_disabled() || !file || !root_p || !file->src) return "";
  if (compiler_hash().empty()) compiler_hash_start();
  const std::string comp = compiler_hash();
  if (comp.empty()) return "";
  auto tbl = cutoff_detail::ensure_decl_table(file);
  if (!tbl) return "";

  std::unordered_set<const void *> visited;
  std::vector<std::string> closure;
  std::function<void(Type)> walk_t;
  std::function<void(const TypeExpr *)> walk_te;
  std::function<void(const Expr *)> walk_e;
  std::function<void(const Stmt *)> walk_s;
  std::function<void(const ProcDecl *, bool)> walk_p;

  walk_t = [&](Type t) {
    if (!t || !visited.insert(t).second) return;
    if (t->physical) walk_t(t->physical);
    if (t->kind == TypeKind::array || t->kind == TypeKind::view || t->kind == TypeKind::optional) {
      walk_t(t->elem);
      return;
    }
    if (t->kind == TypeKind::result) {
      walk_t(t->elem);
      walk_t(t->sum_error);
      return;
    }
    if (t->kind == TypeKind::struct_ && t->struct_decl) {
      const StructDecl *sd = t->struct_decl;
      if (visited.insert(sd).second) {
        closure.push_back("S\t" + tbl->get_struct_key(sd) + "\t" + tbl->get_struct_iface(sd) + "\t" + tbl->get_struct_body(sd));
        for (const Field &f : sd->fields) {
          walk_t(f.type);
          walk_e(f.init);
        }
        for (const ContractClause &inv : sd->invariants) walk_e(inv.expr);
      }
      return;
    }
    if (t->kind == TypeKind::enum_ && t->enum_decl) {
      const EnumDecl *ed = t->enum_decl;
      if (visited.insert(ed).second) {
        closure.push_back("E\t" + tbl->get_enum_key(ed) + "\t" + tbl->get_enum_iface(ed));
        for (const EnumMember &m : ed->members) walk_e(m.value);
      }
      return;
    }
    if (t->kind == TypeKind::union_ && t->union_decl) {
      const UnionDecl *ud = t->union_decl;
      if (visited.insert(ud).second) {
        closure.push_back("U\t" + tbl->get_union_key(ud) + "\t" + tbl->get_union_iface(ud));
        for (const UnionVariant &v : ud->variants) walk_t(v.type);
      }
      return;
    }
  };

  walk_te = [&](const TypeExpr *te) {
    for (; te; te = te->elem) {
      if (te->length) walk_e(te->length);
      for (const TypeArgument &a : te->args) {
        if (a.type) walk_te(a.type);
        if (a.length) walk_e(a.length);
      }
    }
  };

  walk_e = [&](const Expr *e) {
    if (!e) return;
    walk_t(e->type);
    walk_t(e->propagate_type);
    walk_te(e->type_expr);
    if (e->proc) walk_p(e->proc, false);
    if (e->mutation_proc) walk_p(e->mutation_proc, false);
    if (e->constant) {
      const ConstDecl *cd = e->constant;
      if (visited.insert(cd).second) {
        closure.push_back("C\t" + tbl->get_const_key(cd) + "\t" + tbl->get_const_iface(cd) + "\t" + tbl->get_const_body(cd));
        walk_t(cd->type);
        walk_e(cd->expr);
      }
    }
    walk_e(e->lhs);
    walk_e(e->rhs);
    walk_e(e->third);
    for (const Expr *a : e->args) walk_e(a);
    for (const FieldInit &fi : e->fields) walk_e(fi.value);
  };

  walk_s = [&](const Stmt *s) {
    if (!s) return;
    walk_t(s->type);
    walk_te(s->type_expr);
    walk_e(s->expr);
    walk_e(s->expr2);
    walk_e(s->target);
    for (const Expr *d : s->decreases) walk_e(d);
    for (const ContractClause &inv : s->invariants) walk_e(inv.expr);
    for (const Stmt *ch : s->body) walk_s(ch);
    walk_s(s->then_);
    walk_s(s->else_);
    for (const SwitchCase *arm : s->cases) {
      if (!arm) continue;
      if (arm->binding) walk_t(arm->binding->type);
      walk_e(arm->enum_pattern);
      walk_s(arm->body);
    }
  };

  walk_p = [&](const ProcDecl *p, bool is_root) {
    if (!p) return;
    // Include body for the root #prove procedure and for any pure/observer helper that may unfold in contracts/VCs!
    const bool include_body = is_root || (!p->foreign && p->body && (p->pure_decl || p->inline_c || p->contracts.count == 0 || p->ret != &T_VOID));
    const uintptr_t tag = reinterpret_cast<uintptr_t>(p) ^ (include_body ? 1u : 0u);
    if (!visited.insert(reinterpret_cast<const void *>(tag)).second) return;
    if (include_body) {
      closure.push_back("PB\t" + tbl->get_proc_key(p) + "\t" + tbl->get_proc_iface(p) + "\t" + tbl->get_proc_body(p));
    } else {
      closure.push_back("PI\t" + tbl->get_proc_key(p) + "\t" + tbl->get_proc_iface(p));
    }
    walk_t(p->ret);
    walk_te(p->ret_expr);
    for (const Param &prm : p->params) {
      walk_t(prm.type);
      walk_te(prm.type_expr);
    }
    for (const ContractClause &c : p->contracts) walk_e(c.expr);
    for (const Expr *d : p->decreases) walk_e(d);
    if (include_body) walk_s(p->body);
  };

  walk_p(root_p, true);
  std::sort(closure.begin(), closure.end());
  closure.erase(std::unique(closure.begin(), closure.end()), closure.end());

  cutoff_detail::CanonBuf b("coax.prove-verdict.key.v1");
  b.str_view(comp);
  b.u64(opts.prove_steps);
  b.b(opts.wrapping);
  b.str_view(tbl->get_proc_key(root_p));
  b.u32((uint32_t)closure.size());
  for (const std::string &entry : closure) b.str_view(entry);
  const std::string digest = b.finish();
  return digest.size() == 64 ? ("pv1-" + digest) : "";
#else
  (void)file; (void)root_p; (void)opts;
  return "";
#endif
}

static bool cutoff_lookup_prove_verdict(const std::string &key, uint32_t *obligations_out, uint64_t *steps_out) {
#ifndef COAX_BOOTSTRAP_IMPORTER
  if (check_cache_disabled() || key.empty()) return false;
  const std::string dir = library_cache_dir();
  if (dir.empty()) return false;
  std::string body;
  if (!cutoff_detail::read_signed_record(dir, key, "coax.prove-verdict.v1", &body)) return false;
  bool status_ok = false;
  uint32_t obls = 0;
  uint64_t stps = 0;
  size_t pos = 0;
  while (pos < body.size()) {
    size_t nl = body.find('\n', pos);
    if (nl == std::string::npos) break;
    std::string_view line(body.data() + pos, nl - pos);
    pos = nl + 1;
    size_t tab = line.find('\t');
    if (tab == std::string_view::npos) continue;
    std::string_view k = line.substr(0, tab);
    std::string_view v = line.substr(tab + 1);
    if (k == "status" && v == "PROVED") status_ok = true;
    else if (k == "obligations") obls = (uint32_t)strtoull(std::string(v).c_str(), nullptr, 10);
    else if (k == "steps") stps = (uint64_t)strtoull(std::string(v).c_str(), nullptr, 10);
  }
  if (!status_ok) return false;
  if (obligations_out) *obligations_out = obls;
  if (steps_out) *steps_out = stps;
  return true;
#else
  (void)key; (void)obligations_out; (void)steps_out;
  return false;
#endif
}

static void cutoff_save_prove_verdict(const std::string &key, uint32_t obligations, uint64_t steps) {
#ifndef COAX_BOOTSTRAP_IMPORTER
  if (check_cache_disabled() || key.empty()) return;
  const std::string dir = library_cache_dir();
  if (dir.empty()) return;
  std::string body = "status\tPROVED\nobligations\t" + std::to_string(obligations) +
                     "\nsteps\t" + std::to_string(steps) + "\n";
  cutoff_detail::write_signed_record(dir, key, "coax.prove-verdict.v1", body);
#else
  (void)key; (void)obligations; (void)steps;
#endif
}

}  // namespace coax
