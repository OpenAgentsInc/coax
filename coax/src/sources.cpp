// Filesystem/storage transport only. lib/compiler/sources.coax owns syntax,
// canonical-identity admission, cycles and graph budgets. The lexer supplies
// decoded tokens, so comments and string contents cannot become directives.
#include "coax.h"
#include <algorithm>
#include <filesystem>
#include <functional>
#include <mutex>
#include <unordered_map>
#ifdef COAX_BOOTSTRAP_IMPORTER
#include "sources.h"
#else
#include "proto_importer.h"
#endif
namespace coax {
static_assert((uint8_t)Tok::directive == 6 && (uint8_t)Tok::string_lit == 5 &&
              (uint8_t)Tok::semicolon == 15 && (uint8_t)Tok::lparen == 8 &&
              (uint8_t)Tok::rparen == 9 && (uint8_t)Tok::lbrace == 10 &&
              (uint8_t)Tok::rbrace == 11 && (uint8_t)Tok::lbracket == 12 &&
              (uint8_t)Tok::rbracket == 13, "source token ABI");

// Units lie end to end in the composed text, in order: the unit that holds an
// offset is the last one that begins at or before it.
static int32_t unit_index_at(const Source *src, int32_t offset) {
  const auto &units = src->units;
  size_t lo = 0, hi = units.size();
  while (lo < hi) { const size_t mid = lo + (hi - lo) / 2; if (units[mid]->begin <= offset) lo = mid + 1; else hi = mid; }
  if (lo == 0) return -1;
  const auto &unit = units[lo - 1];
  return offset >= unit->begin && offset < unit->end ? (int32_t)(lo - 1) : -1;
}
int32_t source_unit_index(const Source *src, Loc loc) { return unit_index_at(src, diagnostic_loc(src, loc).offset); }
SourcePoint source_point(const Source *src, Loc loc) {
  loc = diagnostic_loc(src, loc);
  int32_t at = unit_index_at(src, loc.offset);
  if (at < 0 && !src->units.empty() && loc.offset == src->units.back()->end && loc.offset >= src->units.back()->begin) at = (int32_t)src->units.size() - 1;
  if (at < 0) return {src->path, loc};
  const auto &unit = src->units[(size_t)at];
  loc.offset -= unit->begin;
  loc.line -= unit->first_line - 1;
  return {unit->path, loc};
}
bool source_authority(const Source *src, Loc loc) {
  const int32_t at = source_unit_index(src, loc);
  return at >= 0 && src->units[(size_t)at]->authority;
}
const SourceUnit *source_unit_at(const Source *src, Loc loc) {
  const int32_t at = source_unit_index(src, loc);
  return at < 0 ? nullptr : src->units[(size_t)at].get();
}
// The checked tuple encoding (SU_decl_id); native code only transports it.
std::string declaration_id(const Source *src, uint8_t kind, Str name, Loc loc) {
  const SourceUnit *unit = source_unit_at(src, loc);
  if (!unit || unit->module.empty()) return "";
  uint8_t out[512];
  int64_t n = SU_decl_id({unit->module.data(), (int64_t)unit->module.size()}, kind, {name.data, name.count}, {out, (int64_t)sizeof out});
  return n < 0 ? "" : std::string((const char *)out, (size_t)n);
}

// Validate complete physical units with the existing Coax grammar kernel, and
// report the syntax errors of a unit the lexer refused (lexed: where).
// Source/proto directives are already parsed by their checked Coax scanners;
// this bridge removes only those token spans, never parses declarations itself.
static bool source_unit_syntax(const Source *source,const std::vector<Token> &tokens,
                               const std::vector<coax_t_SU_Load> &loads,int64_t load_count,const coax_t_SU_Scan &unit,
                               const std::vector<coax_t_SU_Export> &exports,int64_t export_count,const std::vector<Loc> &lexed,
                               std::pair<int64_t,int64_t> script) {
  bool has_proto=false;
  for (const auto &t:tokens) if (t.kind==Tok::directive && str_eq(t.text,"import_proto")) {has_proto=true;break;}
  zvec<coax_t_PS_Import> imports;
  int64_t import_count=0;
  if (has_proto) {
    auto input=parser_tokens(tokens);auto caps=PS_caps((int64_t)input.size(),(int64_t)source->text.size());
    imports=zvec<coax_t_PS_Import>((size_t)caps.imports);
    auto scan=PS_imports({input.data(),(int64_t)input.size()},{imports.data(),(int64_t)imports.size()},false);
    if (scan.code.count) {
      error_at(source,parser_loc(scan.loc),std::string(scan.code.data,(size_t)scan.code.count).c_str(),
               std::string(scan.message.data,(size_t)scan.message.count));return false;
    }
    import_count=scan.count;
  }
  const bool any_blank=load_count!=0 || unit.claims || script.second!=0 || export_count!=0 || import_count!=0;
  std::vector<Token> kept;
  if (any_blank) {
    kept.reserve(tokens.size());
    for (const auto &token:tokens) {
      bool suppressed=false;
      for(int64_t n=0;n<load_count;n++)suppressed=suppressed || (token.loc.offset>=loads[(size_t)n].begin && token.loc.offset<loads[(size_t)n].end);
      suppressed=suppressed || (unit.claims && token.loc.offset>=unit.owner_begin && token.loc.offset<unit.owner_end);
      suppressed=suppressed || (token.loc.offset>=script.first && token.loc.offset<script.second);
      for(int64_t n=0;n<export_count;n++)suppressed=suppressed || (token.loc.offset>=exports[(size_t)n].begin && token.loc.offset<exports[(size_t)n].end);
      for(int64_t n=0;n<import_count;n++)suppressed=suppressed || (token.loc.offset>=imports[(size_t)n].loc.offset && token.loc.offset<imports[(size_t)n].end);
      if(!suppressed || token.kind==Tok::eof)kept.push_back(token);
    }
  }
  const std::vector<Token> &use=any_blank?kept:tokens;
  auto input=parser_tokens(use);auto caps=PS_caps((int64_t)input.size(),(int64_t)source->text.size());
  zvec<coax_t_PS_Node> nodes((size_t)caps.nodes);zvec<uint8_t> message((size_t)caps.message);coax_t_PS_State state{};
  auto parsed=PS_parse({source->text.data(),(int64_t)source->text.size()},{input.data(),(int64_t)input.size()},
                       {nodes.data(),(int64_t)nodes.size()},{&state,1},{message.data(),(int64_t)message.size()});
  if(!parsed.ok) parse_report(source,input,state,std::string((char*)message.data(),(size_t)state.length),lexed,true);
  return parsed.ok;
}

// Package-root resolution for `#load "@pkg/sub/file.coax";` (and `#import_proto "@pkg/..."`).
// CLI `--pkg NAME=DIR` flags override `[packages]` entries in the nearest ancestor `coax.toml`.
static std::vector<std::pair<std::string, std::string>> g_cli_packages;

static bool package_name_valid(const std::string &name) {
  return SU_pkg_name_valid({name.data(), (int64_t)name.size()});
}

static bool parse_package_flag(const std::string &spec, std::string *name_out, std::string *dir_out) {
  const size_t eq = spec.find('=');
  if (eq == std::string::npos || eq == 0 || eq + 1 >= spec.size()) return false;
  const std::string name = spec.substr(0, eq);
  if (!package_name_valid(name)) return false;
  std::filesystem::path dir(spec.substr(eq + 1));
  if (dir.is_relative()) {
    std::error_code ec;
    auto cwd = std::filesystem::current_path(ec);
    if (!ec) dir = cwd / dir;
  }
  *name_out = name;
  *dir_out = dir.lexically_normal().string();
  return true;
}

namespace {
struct PkgTomlScanner {
  const std::string &text;
  size_t pos = 0;
  int32_t line = 1;

  void skip_ws(bool allow_newlines) {
    while (pos < text.size()) {
      const char c = text[pos];
      if (c == ' ' || c == '\t' || c == '\r') {
        pos++;
      } else if (c == '\n' && allow_newlines) {
        pos++;
        line++;
      } else if (c == '#') {
        while (pos < text.size() && text[pos] != '\n') pos++;
      } else {
        break;
      }
    }
  }

  bool at_eol() {
    skip_ws(false);
    if (pos >= text.size()) return true;
    if (text[pos] == '\n') {
      pos++;
      line++;
      return true;
    }
    return false;
  }

  bool parse_string(std::string *out, bool allow_empty = true) {
    if (pos >= text.size() || (text[pos] != '"' && text[pos] != '\'')) return false;
    if (pos + 2 < text.size() && text[pos + 1] == text[pos] && text[pos + 2] == text[pos]) return false;
    const char quote = text[pos++];
    std::string res;
    bool closed = false;
    while (pos < text.size()) {
      const char c = text[pos++];
      if (c == '\n' || c == '\r' || c == '\0') return false;
      if (c == quote) {
        closed = true;
        break;
      }
      if (quote == '"' && c == '\\') {
        if (pos >= text.size()) return false;
        const char next = text[pos++];
        if (next == '\\' || next == '"') res.push_back(next);
        else if (next == 'n') res.push_back('\n');
        else if (next == 'r') res.push_back('\r');
        else if (next == 't') res.push_back('\t');
        else return false;
      } else {
        res.push_back(c);
      }
    }
    if (!closed) return false;
    if (!allow_empty && res.empty()) return false;
    *out = std::move(res);
    return true;
  }

  bool parse_key_seg(std::string *out) {
    skip_ws(false);
    if (pos >= text.size()) return false;
    if (text[pos] == '"' || text[pos] == '\'') return parse_string(out, false);
    const size_t start = pos;
    while (pos < text.size()) {
      const char c = text[pos];
      const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '-' || c == '_';
      if (!ok) break;
      pos++;
    }
    if (pos == start) return false;
    *out = text.substr(start, pos - start);
    return true;
  }

  bool parse_dotted_key(std::vector<std::string> *segs) {
    segs->clear();
    std::string seg;
    if (!parse_key_seg(&seg)) return false;
    segs->push_back(std::move(seg));
    for (;;) {
      skip_ws(false);
      if (pos >= text.size() || text[pos] != '.') break;
      pos++;
      if (!parse_key_seg(&seg)) return false;
      segs->push_back(std::move(seg));
    }
    return true;
  }

  bool skip_other_value(int depth = 0) {
    if (depth > 32) return false;
    skip_ws(false);
    if (pos >= text.size()) return false;
    const char c = text[pos];
    if ((c == '"' || c == '\'') && pos + 2 < text.size() && text[pos + 1] == c && text[pos + 2] == c) {
      pos += 3;
      while (pos + 2 < text.size()) {
        if (text[pos] == '\n') { pos++; line++; continue; }
        if (text[pos] == '\\' && c == '"') {
          pos++;
          if (pos < text.size() && text[pos] == '\n') line++;
          if (pos < text.size()) pos++;
          continue;
        }
        if (text[pos] == c && text[pos + 1] == c && text[pos + 2] == c) {
          pos += 3;
          return true;
        }
        pos++;
      }
      return false;
    }
    if (c == '"' || c == '\'') {
      std::string dummy;
      return parse_string(&dummy, true);
    }
    if (c == '[') {
      pos++;
      for (;;) {
        skip_ws(true);
        if (pos >= text.size()) return false;
        if (text[pos] == ']') { pos++; return true; }
        if (!skip_other_value(depth + 1)) return false;
        skip_ws(true);
        if (pos < text.size() && text[pos] == ',') { pos++; continue; }
        if (pos < text.size() && text[pos] == ']') { pos++; return true; }
        return false;
      }
    }
    if (c == '{') {
      pos++;
      for (;;) {
        skip_ws(true);
        if (pos >= text.size()) return false;
        if (text[pos] == '}') { pos++; return true; }
        std::vector<std::string> k;
        if (!parse_dotted_key(&k)) return false;
        skip_ws(false);
        if (pos >= text.size() || text[pos] != '=') return false;
        pos++;
        if (!skip_other_value(depth + 1)) return false;
        skip_ws(true);
        if (pos < text.size() && text[pos] == ',') { pos++; continue; }
        if (pos < text.size() && text[pos] == '}') { pos++; return true; }
        return false;
      }
    }
    const size_t start = pos;
    while (pos < text.size()) {
      const char ch = text[pos];
      if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '#' || ch == ',' || ch == ']' || ch == '}') break;
      pos++;
    }
    return pos > start;
  }
};
}  // namespace

static bool load_coax_toml_packages(const std::filesystem::path &entry_canonical, const Source *diag_src,
                                    std::unordered_map<std::string, PackageConfig> *pkgs) {
  std::filesystem::path dir = entry_canonical.parent_path();
  std::filesystem::path toml_path;
  while (!dir.empty()) {
    std::error_code ec;
    auto candidate = dir / "coax.toml";
    if (std::filesystem::is_regular_file(candidate, ec)) { toml_path = candidate; break; }
    auto parent = dir.parent_path();
    if (parent == dir) break;
    dir = parent;
  }
  if (toml_path.empty()) return true;
  std::error_code ec;
  auto canonical = std::filesystem::canonical(toml_path, ec);
  const std::filesystem::path real_path = ec ? toml_path : canonical;
  auto bytes = std::filesystem::file_size(real_path, ec);
  if (ec || bytes > (1U << 20)) {
    error_at(diag_src, {1, 1, 0}, "E0601", "cannot read package manifest '" + toml_path.string() + "'");
    return false;
  }
  FILE *f = fopen(real_path.c_str(), "rb");
  if (!f) {
    error_at(diag_src, {1, 1, 0}, "E0601", "cannot open package manifest '" + toml_path.string() + "'");
    return false;
  }
  std::string text;
  text.reserve((size_t)bytes);
  char buf[16384];
  size_t n = 0;
  while ((n = fread(buf, 1, sizeof buf, f)) > 0) text.append(buf, n);
  const bool ok_read = !ferror(f);
  fclose(f);
  if (!ok_read) {
    error_at(diag_src, {1, 1, 0}, "E0601", "failed reading package manifest '" + toml_path.string() + "'");
    return false;
  }
  serve_watch_file(real_path.string(), text, false);
  const std::filesystem::path base_dir = real_path.parent_path();

  struct PendingPkg {
    std::string name;
    int32_t header_line = 1;
    bool has_path = false;
    std::string path;
    bool has_allow = false;
    bool allow_foreign = false;
    bool has_syms = false;
    std::vector<std::string> raw_syms;
  };

  auto fail_toml = [&](int32_t ln, const std::string &why) {
    error_at(diag_src, {1, 1, 0}, "E0601",
             why + " in '" + toml_path.string() + "' at line " + std::to_string(ln));
    return false;
  };

  auto commit_pkg = [&](const PendingPkg &p, int32_t ln) -> bool {
    if (!package_name_valid(p.name)) return fail_toml(ln, "invalid package name '" + p.name + "'");
    if (pkgs->count(p.name)) return fail_toml(ln, "duplicate package '" + p.name + "'");
    if (pkgs->size() >= (size_t)SU_pkg_limit()) {
      return fail_toml(ln, "too many packages (limit " + std::to_string(SU_pkg_limit()) + ")");
    }
    if (!p.has_path || p.path.empty()) {
      return fail_toml(ln, "package '" + p.name + "' is missing required non-empty 'path = \"...\"'");
    }
    PackageConfig pc;
    pc.name = p.name;
    std::filesystem::path resolved(p.path);
    if (resolved.is_relative()) resolved = base_dir / resolved;
    pc.dir = resolved.lexically_normal().string();
    pc.allow_foreign = SU_pkg_effective_allow_foreign({p.name.data(), (int64_t)p.name.size()}, p.has_allow, p.allow_foreign);
    pc.has_foreign_symbols = p.has_syms;
    if (p.has_syms) {
      std::vector<coax_string> raw_cs;
      raw_cs.reserve(p.raw_syms.size());
      for (const std::string &s : p.raw_syms) raw_cs.push_back({s.data(), (int64_t)s.size()});
      std::vector<coax_string> norm_cs(p.raw_syms.size());
      const int64_t n_norm = SU_pkg_normalize_symbols(
          {raw_cs.data(), (int64_t)raw_cs.size()},
          {norm_cs.data(), (int64_t)norm_cs.size()});
      if (n_norm < 0) {
        return fail_toml(ln, "invalid C symbol in foreign_symbols for package '" + p.name + "'");
      }
      pc.foreign_symbols.reserve((size_t)n_norm);
      for (int64_t i = 0; i < n_norm; i++) {
        pc.foreign_symbols.emplace_back(norm_cs[(size_t)i].data, (size_t)norm_cs[(size_t)i].count);
      }
    }
    pkgs->emplace(p.name, std::move(pc));
    return true;
  };

  PkgTomlScanner sc{text};
  auto parse_pkg_field = [&](PendingPkg *p) -> bool {
    const int32_t fline = sc.line;
    std::string field;
    if (!sc.parse_key_seg(&field)) return fail_toml(fline, "expected key in package configuration for '" + p->name + "'");
    sc.skip_ws(false);
    if (sc.pos >= text.size() || text[sc.pos] != '=') {
      return fail_toml(fline, "expected '=' after '" + field + "' for package '" + p->name + "'");
    }
    sc.pos++;
    sc.skip_ws(false);
    if (field == "path") {
      if (p->has_path) return fail_toml(fline, "duplicate 'path' key for package '" + p->name + "'");
      if (!sc.parse_string(&p->path, false)) {
        return fail_toml(fline, "'path' for package '" + p->name + "' must be a non-empty string");
      }
      p->has_path = true;
      return true;
    }
    if (field == "allow_foreign") {
      if (p->has_allow) return fail_toml(fline, "duplicate 'allow_foreign' key for package '" + p->name + "'");
      std::string btok;
      if (sc.pos >= text.size() || text[sc.pos] == '"' || text[sc.pos] == '\'' || !sc.parse_key_seg(&btok) ||
          (btok != "true" && btok != "false")) {
        return fail_toml(fline, "'allow_foreign' for package '" + p->name + "' must be true or false");
      }
      p->allow_foreign = (btok == "true");
      p->has_allow = true;
      return true;
    }
    if (field == "foreign_symbols") {
      if (p->has_syms) return fail_toml(fline, "duplicate 'foreign_symbols' key for package '" + p->name + "'");
      if (sc.pos >= text.size() || text[sc.pos] != '[') {
        return fail_toml(fline, "'foreign_symbols' for package '" + p->name + "' must be a string array [...]");
      }
      sc.pos++;
      for (;;) {
        sc.skip_ws(true);
        if (sc.pos >= text.size()) return fail_toml(sc.line, "unclosed 'foreign_symbols' array for package '" + p->name + "'");
        if (text[sc.pos] == ']') { sc.pos++; break; }
        const int32_t sline = sc.line;
        std::string sym;
        if (!sc.parse_string(&sym, true)) {
          return fail_toml(sline, "entries in 'foreign_symbols' for package '" + p->name + "' must be strings");
        }
        if (p->raw_syms.size() >= (size_t)SU_foreign_sym_limit()) {
          return fail_toml(sline, "too many foreign_symbols for package '" + p->name + "'");
        }
        p->raw_syms.push_back(std::move(sym));
        sc.skip_ws(true);
        if (sc.pos < text.size() && text[sc.pos] == ',') { sc.pos++; continue; }
        if (sc.pos < text.size() && text[sc.pos] == ']') { sc.pos++; break; }
        return fail_toml(sc.line, "expected ',' or ']' in 'foreign_symbols' for package '" + p->name + "'");
      }
      p->has_syms = true;
      return true;
    }
    return fail_toml(fline, "unknown key '" + field + "' for package '" + p->name + "' (expected path, allow_foreign, or foreign_symbols)");
  };

  enum class SectionMode { Other, PackagesTable, NamedPackage };
  SectionMode mode = SectionMode::Other;
  bool seen_packages_table = false;
  PendingPkg active_pkg;

  auto flush_active_pkg = [&]() -> bool {
    if (mode != SectionMode::NamedPackage) return true;
    const bool ok = commit_pkg(active_pkg, active_pkg.header_line);
    active_pkg = PendingPkg{};
    mode = SectionMode::Other;
    return ok;
  };

  for (;;) {
    sc.skip_ws(true);
    if (sc.pos >= text.size()) break;
    const int32_t stmt_line = sc.line;
    if (text[sc.pos] == '[') {
      if (!flush_active_pkg()) return false;
      const bool array_table = (sc.pos + 1 < text.size() && text[sc.pos + 1] == '[');
      sc.pos += array_table ? 2 : 1;
      std::vector<std::string> segs;
      if (!sc.parse_dotted_key(&segs)) return fail_toml(stmt_line, "malformed section header");
      sc.skip_ws(false);
      if (array_table) {
        if (sc.pos + 1 >= text.size() || text[sc.pos] != ']' || text[sc.pos + 1] != ']') {
          return fail_toml(stmt_line, "malformed section header");
        }
        sc.pos += 2;
      } else {
        if (sc.pos >= text.size() || text[sc.pos] != ']') {
          return fail_toml(stmt_line, "malformed section header");
        }
        sc.pos++;
      }
      if (!sc.at_eol()) return fail_toml(stmt_line, "malformed section header");
      if (segs[0] == "packages") {
        if (array_table) return fail_toml(stmt_line, "[[packages]] array-of-tables is not supported");
        if (segs.size() == 1) {
          if (seen_packages_table) return fail_toml(stmt_line, "duplicate [packages] section");
          seen_packages_table = true;
          mode = SectionMode::PackagesTable;
        } else if (segs.size() == 2) {
          if (!package_name_valid(segs[1])) {
            return fail_toml(stmt_line, "invalid package name '" + segs[1] + "' in [packages.<name>]");
          }
          if (pkgs->count(segs[1])) {
            return fail_toml(stmt_line, "duplicate package '" + segs[1] + "'");
          }
          mode = SectionMode::NamedPackage;
          active_pkg = PendingPkg{};
          active_pkg.name = segs[1];
          active_pkg.header_line = stmt_line;
        } else {
          return fail_toml(stmt_line, "unexpected nested section under [packages]");
        }
      } else {
        mode = SectionMode::Other;
      }
      continue;
    }

    if (mode == SectionMode::Other) {
      std::vector<std::string> ignored_key;
      if (!sc.parse_dotted_key(&ignored_key)) return fail_toml(stmt_line, "malformed key");
      sc.skip_ws(false);
      if (sc.pos >= text.size() || text[sc.pos] != '=') return fail_toml(stmt_line, "expected '='");
      sc.pos++;
      if (!sc.skip_other_value() || !sc.at_eol()) return fail_toml(stmt_line, "malformed value");
      continue;
    }

    if (mode == SectionMode::PackagesTable) {
      std::string key;
      if (!sc.parse_key_seg(&key)) {
        return fail_toml(stmt_line, "invalid package entry under [packages]");
      }
      sc.skip_ws(false);
      if (sc.pos >= text.size() || text[sc.pos] != '=') {
        return fail_toml(stmt_line, "expected 'name = \"dir\"' or inline table under [packages]");
      }
      sc.pos++;
      sc.skip_ws(false);
      if (!package_name_valid(key)) {
        return fail_toml(stmt_line, "invalid package entry under [packages]");
      }
      if (sc.pos < text.size() && (text[sc.pos] == '"' || text[sc.pos] == '\'')) {
        PendingPkg p;
        p.name = key;
        p.header_line = stmt_line;
        if (!sc.parse_string(&p.path, false) || !sc.at_eol()) {
          return fail_toml(stmt_line, "invalid package entry under [packages]");
        }
        p.has_path = true;
        if (!commit_pkg(p, stmt_line)) return false;
      } else if (sc.pos < text.size() && text[sc.pos] == '{') {
        sc.pos++;
        PendingPkg p;
        p.name = key;
        p.header_line = stmt_line;
        for (;;) {
          sc.skip_ws(true);
          if (sc.pos >= text.size()) return fail_toml(sc.line, "unclosed inline table for package '" + key + "'");
          if (text[sc.pos] == '}') { sc.pos++; break; }
          if (!parse_pkg_field(&p)) return false;
          sc.skip_ws(true);
          if (sc.pos < text.size() && text[sc.pos] == ',') { sc.pos++; continue; }
          if (sc.pos < text.size() && text[sc.pos] == '}') { sc.pos++; break; }
          return fail_toml(sc.line, "expected ',' or '}' in inline table for package '" + key + "'");
        }
        if (!sc.at_eol()) return fail_toml(sc.line, "unexpected trailing tokens after inline table for package '" + key + "'");
        if (!commit_pkg(p, stmt_line)) return false;
      } else {
        return fail_toml(stmt_line, "invalid package entry under [packages]");
      }
      continue;
    }

    if (!parse_pkg_field(&active_pkg)) return false;
    if (!sc.at_eol()) return fail_toml(sc.line, "unexpected trailing tokens in [packages." + active_pkg.name + "]");
  }
  return flush_active_pkg();
}

static bool resolve_package_path(const std::unordered_map<std::string, PackageConfig> &pkgs,
                                 const std::string &raw, std::string *resolved_out, std::string *err_out,
                                 std::string *pkg_out = nullptr) {
  const size_t slash = raw.find('/', 1);
  if (slash == std::string::npos || slash == 1 || slash + 1 >= raw.size()) {
    *err_out = "malformed package path '" + raw + "' (expected \"@NAME/path.coax\")";
    return false;
  }
  const std::string pkg = raw.substr(1, slash - 1);
  const std::string sub = raw.substr(slash + 1);
  if (!package_name_valid(pkg)) {
    *err_out = "invalid package name '@" + pkg + "' in '" + raw + "'";
    return false;
  }
  auto it = pkgs.find(pkg);
  if (it == pkgs.end()) {
    *err_out = "unknown package '@" + pkg + "' in '" + raw + "' (pass --pkg " + pkg + "=DIR or add " + pkg + " = \"...\" under [packages] in coax.toml)";
    return false;
  }
  if (sub.empty() || sub[0] == '/') {
    *err_out = "package path '" + raw + "' must be relative to '@" + pkg + "'";
    return false;
  }
  std::filesystem::path sub_norm = std::filesystem::path(sub).lexically_normal();
  if (sub_norm.is_absolute() || sub_norm.empty() || sub_norm == "." || *sub_norm.begin() == "..") {
    *err_out = "package path '" + raw + "' escapes package root '@" + pkg + "'";
    return false;
  }
  if (pkg_out) *pkg_out = pkg;
  *resolved_out = (std::filesystem::path(it->second.dir) / sub_norm).lexically_normal().string();
  return true;
}

// composed: the composed text's tokens, from each unit's own lex. A unit is
// lexed here to find its directives, and the composed text is the units with
// those directives blanked, each on its own lines, so lexing it again would
// make the same tokens at shifted places (fivelab: 2.1 million tokens, 4 s,
// #13131). Left empty when the composed text must be lexed.
static bool load_sources(Arena *arena, Source *src, const char *path, std::vector<Token> *composed) {
  struct Unit {
    std::shared_ptr<SourceUnit> source;
    std::string masked;
    std::vector<std::pair<int64_t,int64_t>> blank;  // directive byte spans blanked in masked
    uint8_t state = 1;
    bool balanced = true;
    std::vector<std::pair<int64_t,int64_t>> loaders; // (loading unit, directive offset there)
  };
  std::vector<std::shared_ptr<Unit>> units;
  int64_t total = 0;
  bool composition = false;
  bool exhausted = false;  // E0603: no further load can fit, so loading stops
  std::vector<int64_t> finished; // units in the order their loads completed
  src->path = path;
  std::unordered_map<std::string, PackageConfig> pkgs;
  std::unordered_map<std::string, int64_t> pkg_index;
  {
    std::error_code ec;
    auto entry_canon = std::filesystem::canonical(path, ec);
    if (!ec && std::filesystem::is_regular_file(entry_canon, ec)) {
      if (!load_coax_toml_packages(entry_canon, src, &pkgs)) return false;
    }
    for (const auto &kv : g_cli_packages) {
      auto it = pkgs.find(kv.first);
      if (it != pkgs.end()) {
        it->second.dir = kv.second;
      } else {
        PackageConfig pc;
        pc.name = kv.first;
        pc.dir = kv.second;
        pc.allow_foreign = SU_pkg_effective_allow_foreign({kv.first.data(), (int64_t)kv.first.size()}, false, false);
        pc.has_foreign_symbols = false;
        pkgs.emplace(kv.first, std::move(pc));
      }
    }
    if (pkgs.size() > (size_t)SU_pkg_limit()) {
      error_at(src, {1, 1, 0}, "E0601", "too many configured packages (limit " + std::to_string(SU_pkg_limit()) + ")");
      return false;
    }
    src->packages.clear();
    src->packages.reserve(pkgs.size());
    for (const auto &kv : pkgs) src->packages.push_back(kv.second);
    std::sort(src->packages.begin(), src->packages.end(),
              [](const PackageConfig &a, const PackageConfig &b) { return a.name < b.name; });
    for (size_t i = 0; i < src->packages.size(); i++) pkg_index[src->packages[i].name] = (int64_t)i;
  }
  std::vector<coax_t_SU_PkgEdge> pkg_edges;
  std::function<bool(const std::string &, int64_t, const Source *, Loc, int64_t, bool, int64_t)> visit;
  visit = [&](const std::string &display, int64_t depth, const Source *parent, Loc directive, int64_t from, bool checks, int64_t edge_pkg) {
    std::error_code ec;
    auto canonical = std::filesystem::canonical(display, ec);
    if (ec || !std::filesystem::is_regular_file(canonical, ec)) {
      error_at(parent, directive, "E0601", "cannot read source unit '" + display + "'");
      return false;
    }
    const std::string key = canonical.string();
    std::vector<coax_string> names; std::vector<uint8_t> states;
    for (const auto &u : units) {names.push_back({u->source->canonical.data(),(int64_t)u->source->canonical.size()});states.push_back(u->state);}
    auto found = SU_visit({names.data(),(int64_t)names.size()}, {states.data(),(int64_t)states.size()}, {key.data(),(int64_t)key.size()});
    if (found.action == 1) {
      units[(size_t)found.index]->loaders.push_back({from,directive.offset});
      if (from>=0) {
        units[(size_t)from]->source->loads.push_back((int32_t)found.index);
        units[(size_t)from]->source->check_loads.push_back(checks);
        pkg_edges.push_back({from, found.index, edge_pkg});
      }
      return true;
    }
    if (found.action == 2) {
      error_at(parent,directive,"E0602","source cycle loads active unit '" + display + "'");
      return false;
    }
    auto bytes = std::filesystem::file_size(canonical,ec);
    if (ec || bytes > INT64_MAX || !SU_admit((int64_t)units.size(),depth,total,(int64_t)bytes)) {
      error_at(parent,directive,"E0603","source graph exceeds its unit, depth or byte budget");
      exhausted=true;return false;
    }
    auto u = std::make_shared<Unit>();u->source=std::make_shared<SourceUnit>();
    u->source->path=display;u->source->canonical=key;
    FILE *f = fopen(key.c_str(),"rb");
    if (!f) {error_at(parent,directive,"E0601","cannot open source unit '"+display+"'");return false;}
    u->source->text.reserve((size_t)bytes);
    char buffer[65536];size_t n;
    while ((n=fread(buffer,1,sizeof buffer,f))>0) {
      if (!SU_admit((int64_t)units.size(),depth,total,(int64_t)u->source->text.size()+(int64_t)n)) {
        fclose(f);error_at(parent,directive,"E0603","source bytes grew beyond the graph budget");exhausted=true;return false;
      }
      u->source->text.append(buffer,n);
    }
    bool read_ok=!ferror(f);fclose(f);
    if (!read_ok) {error_at(parent,directive,"E0601","failed reading source unit '"+display+"'");return false;}
    serve_watch_file(key,u->source->text,true);
    total+=(int64_t)u->source->text.size();units.push_back(u);
    capacity_use("source units","E0603",units.size(),(uint64_t)SU_unit_limit());
    capacity_use("source bytes","E0603",(uint64_t)total,(uint64_t)SU_byte_limit());
    capacity_use("source load depth","E0603",(uint64_t)depth+1,(uint64_t)SU_depth_limit());
    const int64_t self=(int64_t)units.size()-1;
    // A unit that fails is finished, not active: a later load of it is no cycle.
    auto stop=[&]{u->state=2;return false;};
    if (from>=0) u->loaders.push_back({from,directive.offset});
    if (from>=0) {
      units[(size_t)from]->source->loads.push_back((int32_t)self);
      units[(size_t)from]->source->check_loads.push_back(checks);
      pkg_edges.push_back({from, self, edge_pkg});
    }
    Source local;local.path=display;local.text=u->source->text;
    std::vector<Token> tokens;
    // A resident compiler may hold this unit's lex from an earlier compile of the same bytes.
    std::shared_ptr<const UnitLex> kept=serve_find_unit(local.text);
    std::vector<Loc> lexed;bool lexed_ok=true;
    if (kept) unit_tokens(*kept,local.text.data(),&tokens);
    else lexed_ok=lex(arena,&local,&tokens,&lexed);
    bool learned=lexed_ok && !kept;  // something a resident does not hold yet
    if (learned) kept=unit_lex(local.text,tokens);
    if (lexed_ok) u->source->lexed=kept;
    std::vector<coax_t_SU_Token> records;
    records.reserve(tokens.size());
    for (const auto &t : tokens) {
      const auto text=t.kind==Tok::string_lit?t.string_value:t.text;
      records.push_back({(uint32_t)t.kind,{text.data,text.count},t.loc.offset,t.loc.offset+t.text.count});
    }
    std::vector<coax_t_SU_Load> loads((size_t)SU_load_limit());
    auto scan=SU_scan({records.data(),(int64_t)records.size()},{loads.data(),(int64_t)loads.size()});
    if (scan.error) {
      Loc at{1,1,(int32_t)scan.offset};
      for (const auto &t:tokens) if (t.loc.offset==at.offset) {at=t.loc;break;}
      if (scan.error==4) error_at(&local,at,"E0600","#load \"FILE.coax\" as NAME requires an identifier alias followed by ';'","#load \"hud.coax\" as hud;");
      else if (scan.error==5) error_at(&local,at,"E0608","module parameters are not supported","load the module as written: #load \"hud.coax\" as hud;");
      else if (scan.error==6) error_at(&local,at,"E0609","an aliased #load names a .coax file path; package search is not supported","write the relative path: #load \"lib/hud.coax\" as hud;");
      else if (scan.error==3) error_at(&local,at,"E0605","#module requires one top-level lowercase dotted ID string followed by ';'","write #module \"engine.hud\"; once, at file scope");
      else error_at(&local,at,scan.error==2?"E0603":"E0600",scan.error==2?"too many source loads in one unit":"#load requires a top-level nonempty NUL-free string path followed by ';'");
      return stop();
    }
    capacity_use("loads in one source unit","E0603",(uint64_t)scan.count,(uint64_t)SU_load_limit());
    if (scan.claims) {
      std::vector<coax_string> claims;
      for (const auto &other:units) claims.push_back({other->source->module.data(),other->source->claims?(int64_t)other->source->module.size():0});
      claims.back()={nullptr,0};
      const std::string id(scan.owner.data,(size_t)scan.owner.count);
      auto prior=SU_claim_index({claims.data(),(int64_t)claims.size()},{id.data(),(int64_t)id.size()});
      if (prior>=0) {
        Loc at{1,1,(int32_t)scan.owner_begin};for(const auto &t:tokens)if(t.loc.offset==at.offset){at=t.loc;break;}
        error_at(&local,at,"E0606","logical module '"+id+"' is already claimed by '"+units[(size_t)prior]->source->path+"'");
        return stop();
      }
      u->source->claims=true;u->source->module=id;
    }
    // Export lists name declarations the unit's logical module exposes; the
    // directive bytes are blanked like #module, so the parser never sees them.
    std::vector<coax_t_SU_Export> exported((size_t)SU_export_limit());
    auto list=SU_exports({records.data(),(int64_t)records.size()},{exported.data(),(int64_t)exported.size()});
    if (list.error) {
      Loc at{1,1,(int32_t)list.offset};
      for (const auto &t:tokens) if (t.loc.offset==at.offset) {at=t.loc;break;}
      if (list.error==3) error_at(&local,at,"E0614","an export list names this module's own declarations; reexports are not supported","export the declaration from the module that declares it");
      else error_at(&local,at,"E0613",list.error==2?"too many exported names in one unit":"#export requires file-scope identifiers separated by ',' and followed by ';'","#export hud_slot, HudRect;");
      return stop();
    }
    capacity_use("exports in one source unit","E0613",(uint64_t)list.count,(uint64_t)SU_export_limit());
    // A realm-script directive (#script "name"; or #script_api;) is scanned by
    // the checked Coax profile and blanked like #module. The bootstrap compiler
    // has no profile: there the directive reaches the parser and is refused.
    std::pair<int64_t,int64_t> script_span{0,0};
#ifndef COAX_BOOTSTRAP_IMPORTER
    {
      auto script=SP_scan({records.data(),(int64_t)records.size()});
      if (script.error) {
        Loc at{1,1,(int32_t)script.offset};
        for (const auto &t:tokens) if (t.loc.offset==at.offset) {at=t.loc;break;}
        if (script.error==2) error_at(&local,at,"E0980","a realm-script directive stands at file scope","write #script \"name\"; once, outside every block");
        else if (script.error==3) error_at(&local,at,"E0980","a unit has one realm-script directive","keep one #script \"name\"; or one #script_api; a unit");
        else if (script.error==4) error_at(&local,at,"E0980","a realm script's name is 1 to 48 lowercase letters, digits and hyphens, and starts with a letter","#script \"patrol-in-pairs\";");
        else error_at(&local,at,"E0980","#script requires a name string followed by ';', and #script_api only ';'","#script \"patrol-in-pairs\";");
        return stop();
      }
      if (script.kind) {
        u->source->script=(uint8_t)script.kind;u->source->script_name.assign(script.name.data,(size_t)script.name.count);
        Loc at{1,1,(int32_t)script.begin};
        for (const auto &t:tokens) if (t.loc.offset==at.offset) {at=t.loc;break;}
        u->source->script_at=at;script_span={script.begin,script.end};
      }
    }
#endif
    // After lexer errors the unit's syntax errors are still reported, then it stops.
    if (!lexed_ok) {source_unit_syntax(&local,tokens,loads,scan.count,scan,exported,list.count,lexed,script_span);return stop();}
    u->source->authority=scan.authority;u->balanced=scan.balanced;u->masked=local.text;
    for (int64_t i=0;i<scan.count;i++) u->blank.push_back({loads[(size_t)i].begin,loads[(size_t)i].end});
    if (scan.claims) u->blank.push_back({scan.owner_begin,scan.owner_end});
    if (script_span.second) u->blank.push_back(script_span);
    for (int64_t i=0;i<list.count;i++) u->blank.push_back({exported[(size_t)i].begin,exported[(size_t)i].end});
    composition=composition || scan.count!=0;
    if (composition && !u->balanced) {
      error_at(&local,{1,1,0},"E0604","source delimiters must balance within a unit and fit depth 128");return stop();
    }
    if (composition && !kept->syntax) {
      if (!source_unit_syntax(&local,tokens,loads,scan.count,scan,exported,list.count,lexed,script_span)) return stop();
      kept->syntax=true;learned=true;
    }
    if (learned) serve_keep_unit(kept);
    for (int64_t i=0;i<list.count;i++) {
      const auto &e=exported[(size_t)i];Loc at{1,1,(int32_t)e.at};
      for (const auto &t:tokens) if (t.loc.offset==at.offset) {at=t.loc;break;}
      u->source->exports.push_back({std::string(e.name.data,(size_t)e.name.count),at});
      for (int64_t b=e.begin;b<e.end;b++) if (u->masked[(size_t)b]!='\n' && u->masked[(size_t)b]!='\r')u->masked[(size_t)b]=' ';
    }
    if (scan.claims) for (int64_t at=scan.owner_begin;at<scan.owner_end;at++) if (u->masked[(size_t)at]!='\n' && u->masked[(size_t)at]!='\r')u->masked[(size_t)at]=' ';
    for (int64_t at=script_span.first;at<script_span.second;at++) if (u->masked[(size_t)at]!='\n' && u->masked[(size_t)at]!='\r')u->masked[(size_t)at]=' ';
    // Resolve load directives before releasing per-unit token buffers, so deep
    // #load graphs never retain duplicate token vectors on the recursion stack.
    struct PendingLoad { std::string path, alias; Loc at; int32_t alias_begin; bool checks; int64_t edge_pkg; std::string error; };
    std::vector<PendingLoad> pending_loads;
    pending_loads.reserve((size_t)scan.count);
    for (int64_t i=0;i<scan.count;i++) {
      const auto &r=loads[(size_t)i];
      for (int64_t at=r.begin;at<r.end;at++) if (u->masked[(size_t)at]!='\n' && u->masked[(size_t)at]!='\r')u->masked[(size_t)at]=' ';
      const std::string raw_path(r.path.data,(size_t)r.path.count);
      Loc at{1,1,(int32_t)r.begin};for(const auto &t:tokens)if(t.loc.offset==at.offset){at=t.loc;break;}
      std::string next_str, pkg_err;
      int64_t load_pkg_idx = -1;
      if (!raw_path.empty() && raw_path[0]=='@') {
        std::string pkg_name;
        if (resolve_package_path(pkgs, raw_path, &next_str, &pkg_err, &pkg_name)) {
          auto pit = pkg_index.find(pkg_name);
          if (pit != pkg_index.end()) load_pkg_idx = pit->second;
        }
      } else {
        std::filesystem::path next(raw_path);
        if (next.is_relative()) next=std::filesystem::path(display).parent_path()/next;
        next_str=next.lexically_normal().string();
      }
      pending_loads.push_back({next_str,r.alias.count?std::string(r.alias.data,(size_t)r.alias.count):std::string(),at,(int32_t)r.alias_begin,r.checks,load_pkg_idx,pkg_err});
    }
    std::vector<Token>().swap(tokens);
    std::vector<coax_t_SU_Token>().swap(records);
    std::vector<coax_t_SU_Load>().swap(loads);
    std::vector<coax_t_SU_Export>().swap(exported);
    // Keep the original bytes for diagnostics; only the compiler's flat input is blanked.
    // A load that fails is reported and the next one is still tried.
    bool loaded=true;
    for (const auto &pl : pending_loads) {
      if (!pl.error.empty()) {
        error_at(&local,pl.at,"E0601",pl.error);
        loaded=false;if (exhausted || error_limit()) break;continue;
      }
      if (!visit(pl.path,depth+1,&local,pl.at,self,pl.checks,pl.edge_pkg)) {loaded=false;if (exhausted || error_limit()) break;continue;}
      if (!pl.alias.empty()) u->source->aliases.push_back({pl.alias,u->source->loads.back(),pl.alias_begin});
    }
    u->state=2;finished.push_back(self);return loaded;
  };
  if (!visit(path,0,src,{1,1,0},-1,false,-1)) return false;
  if (!src->packages.empty() && !units.empty()) {
    std::unique_ptr<bool[]> reached_buf(new bool[units.size()]);
    for (size_t pi = 0; pi < src->packages.size(); pi++) {
      for (size_t u = 0; u < units.size(); u++) reached_buf[u] = false;
      if (SU_pkg_propagate((int64_t)units.size(), {pkg_edges.data(), (int64_t)pkg_edges.size()},
                           (int64_t)pi, {reached_buf.get(), (int64_t)units.size()})) {
        for (size_t u = 0; u < units.size(); u++) {
          if (reached_buf[u]) units[u]->source->packages.push_back(src->packages[pi].name);
        }
      }
    }
  }
  // A check unit is one the entry reaches only through a check load (#load "FILE" #test;).
  {
    std::vector<bool> product(units.size(),false);std::vector<size_t> work{0};product[0]=true;
    while (!work.empty()) {
      const SourceUnit &u=*units[work.back()]->source;work.pop_back();
      for (size_t i=0;i<u.loads.size();i++) {
        const size_t next=(size_t)u.loads[i];
        if (u.check_loads[i] || product[next]) continue;
        product[next]=true;work.push_back(next);
      }
    }
    for (size_t i=0;i<units.size();i++) units[i]->source->check_unit=!product[i];
  }
  int32_t line=1;
  src->text.reserve((size_t)total+units.size()+1);
  for (const auto &u:units) {
    u->source->begin=(int32_t)src->text.size();u->source->first_line=line;
    src->text+=u->masked;
    // A physical boundary cannot join tokens or extend a line comment into the next unit.
    if (composition && (src->text.empty() || src->text.back()!='\n'))src->text+='\n';
    line+=(int32_t)std::count(src->text.begin()+u->source->begin,src->text.end(),'\n');
    u->source->end=(int32_t)src->text.size();src->units.push_back(u->source);
  }
  // Each unit begins a line of the composed text, so a token keeps its column
  // and moves by its unit's first line and offset. The lexer's own limit on a
  // source's bytes is its to report.
  if (LX_capacities((int64_t)src->text.size()).decoded) {
    size_t count=1;
    for (const auto &u:units) if (u->source->lexed) count+=u->source->lexed->tokens.size();
    composed->reserve(count);
    for (const auto &u:units) {
      const SourceUnit &unit=*u->source;
      if (!unit.lexed) continue;
      const UnitLex &lx=*unit.lexed;
      for (const UnitToken &v:lx.tokens) {
        if ((Tok)v.kind==Tok::eof) continue;
        bool blanked=false;
        for (const auto &[from,to]:u->blank) if (v.offset>=from && v.offset<to) {blanked=true;break;}
        if (blanked) continue;
        Token t;
        t.kind=(Tok)v.kind;
        t.loc={v.line+unit.first_line-1,v.col,v.offset+unit.begin};
        t.text={src->text.data()+unit.begin+v.text,v.count};
        t.int_value=v.int_value;t.float_value=v.float_value;t.float_bits=v.float_bits;
        if (v.decoded>=0) t.string_value={lx.decoded.data()+v.decoded,v.decoded_count};
        composed->push_back(t);
      }
    }
    Token eof;
    const size_t last=src->text.rfind('\n');
    eof.loc={line,(int32_t)(src->text.size()-(last==std::string::npos?0:last+1))+1,(int32_t)src->text.size()};
    eof.text={src->text.data()+src->text.size(),0};
    composed->push_back(eof);
  }
  // Owners in topological order (a loader finishes after what it loads): a
  // claim owns itself; an unclaimed member joins its loaders' owners, which
  // SU_owner_join keeps independent of load and traversal order.
  std::vector<int64_t> owner(units.size(),-1);
  bool owned=true;
  for (auto it=finished.rbegin();it!=finished.rend();++it) {
    const auto &u=units[(size_t)*it];
    if (u->source->claims) {owner[(size_t)*it]=*it;continue;}
    int64_t joined=-1;
    for (const auto &edge:u->loaders) {
      int64_t before=joined;joined=SU_owner_join(joined,owner[(size_t)edge.first]);
      if (joined==-2) {
        const auto &from=units[(size_t)edge.first]->source;
        int32_t offset=from->begin+(int32_t)edge.second;
        Loc at{1,1,offset};
        for (int32_t i=0;i<offset;i++) if (src->text[(size_t)i]=='\n') {at.line++;at.col=1;} else at.col++;
        error_at(src,at,"E0607","source unit '"+u->source->path+"' has no #module of its own and is loaded under two logical modules, '"+
                 units[(size_t)before]->source->module+"' and '"+units[(size_t)owner[(size_t)edge.first]]->source->module+"'",
                 "give the shared unit its own #module, or load it under one module only");
        owned=false;joined=-1;break;
      }
    }
    owner[(size_t)*it]=joined;
  }
  if (!owned) return false;
  for (size_t i=0;i<units.size();i++) if (owner[i]>=0) units[i]->source->module=units[(size_t)owner[i]]->source->module;
  // An alias names the loaded unit's own claim, so it binds to that logical
  // module's declaration IDs and never to a path. Within one module an alias
  // means one module.
  auto alias_loc=[&](const SourceUnit *from,int32_t offset){
    Loc at{1,1,from->begin+offset};
    for (int32_t i=0;i<at.offset;i++) if (src->text[(size_t)i]=='\n') {at.line++;at.col=1;} else at.col++;
    return at;
  };
  bool homed=true;
  for (const auto &u:units) if (!u->source->exports.empty() && u->source->module.empty()) {
    const auto &e=u->source->exports.front();
    error_at(src,{u->source->first_line+e.loc.line-1,e.loc.col,u->source->begin+e.loc.offset},"E0615",
             "#export in '"+u->source->path+"', which belongs to no logical module",
             "claim one with #module \"some.id\"; or load this file from a unit that does");
    homed=false;
  }
  if (!homed) return false;
  bool aliased=true;
  std::vector<std::pair<const SourceUnit*,const SourceUnit::Alias*>> seen;
  for (const auto &u:units) for (const auto &a:u->source->aliases) {
    const auto &target=units[(size_t)a.target]->source;
    if (!target->claims) {
      error_at(src,alias_loc(u->source.get(),a.offset),"E0610","alias '"+a.name+"' names '"+target->path+"', which has no #module of its own",
               "add #module \"some.id\"; to that file, or load it without an alias");
      aliased=false;continue;
    }
    bool clash=false;
    for (const auto &[from,b]:seen) {
      if (b->name==a.name && from->module==u->source->module && units[(size_t)b->target]->source->module!=target->module) {
        error_at(src,alias_loc(u->source.get(),a.offset),"E0611","alias '"+a.name+"' already names module '"+units[(size_t)b->target]->source->module+"' here",
                 "pick another alias");
        aliased=false;clash=true;break;
      }
    }
    if (!clash) seen.push_back({u->source.get(),&a});
  }
  return aliased;
}
// A unit's path inside its checkout (ax-check-reuse-trees): its canonical path
// relative to the nearest directory above it that holds .git (a clone's
// directory or a worktree's file). Check verdicts and reuse records are keyed
// by it, so a check that passed in one worktree, or in release.sh's temporary
// tree, is reused by another with the same sources (#13077: keyed by the
// absolute path, a fresh worktree reused none of fivelab's 1,049 checks). A
// unit outside any checkout keeps its canonical path.
std::string tree_path(const std::string &canonical) {
  static std::mutex mu;
  static std::unordered_map<std::string, std::string> roots;
  const size_t slash = canonical.find_last_of('/');
  if (slash == std::string::npos) return canonical;
  const std::string dir = canonical.substr(0, slash);
  std::string root;
  bool found = false;
  {
    std::lock_guard<std::mutex> lock(mu);
    auto it = roots.find(dir);
    if (it != roots.end()) { root = it->second; found = true; }
  }
  if (!found) {
    std::error_code ec;
    for (std::filesystem::path at(dir); !at.empty(); at = at.parent_path()) {
      if (std::filesystem::exists(at / ".git", ec)) { root = at.string(); break; }
      if (at == at.parent_path()) break;
    }
    std::lock_guard<std::mutex> lock(mu);
    roots.emplace(dir, root);
  }
  if (!root.empty() && canonical.size() > root.size() + 1 &&
      canonical.compare(0, root.size(), root) == 0 && canonical[root.size()] == '/')
    return canonical.substr(root.size() + 1);
  return canonical;
}

bool package_foreign_admit(const File *file) {
  if (!file || !file->src) return true;
  const Source *src = file->src;
  std::vector<coax_t_SU_PkgPolicy> policies;
  std::vector<coax_string> syms;
  policies.reserve(src->packages.size());
  for (const PackageConfig &pc : src->packages) {
    const int64_t off = (int64_t)syms.size();
    for (const std::string &s : pc.foreign_symbols) {
      syms.push_back({s.data(), (int64_t)s.size()});
    }
    policies.push_back({{pc.name.data(), (int64_t)pc.name.size()},
                        pc.allow_foreign,
                        pc.has_foreign_symbols,
                        off,
                        (int64_t)pc.foreign_symbols.size()});
  }
  const coax_rv_t_SU_PkgPolicy pol_view{policies.data(), (int64_t)policies.size()};
  const coax_rv_string sym_view{syms.data(), (int64_t)syms.size()};

  bool ok = true;
  auto check_proc = [&](const ProcDecl *p) {
    if (!p || p->origin || !p->foreign) return;
    const SourceUnit *unit = source_unit_at(src, p->loc);
    if (!unit || unit->packages.empty()) return;
    const std::string sym(p->name.data, (size_t)p->name.count);
    const coax_string sym_cs{sym.data(), (int64_t)sym.size()};
    for (const std::string &pkg_name : unit->packages) {
      const uint8_t verdict = SU_pkg_admit_foreign(
          pol_view, sym_view, {pkg_name.data(), (int64_t)pkg_name.size()}, sym_cs);
      if (verdict == 0) continue;
      ok = false;
      if (verdict == 1) {
        error_at(src, p->loc, "E0617",
                 "package '@" + pkg_name + "' is not permitted to declare #foreign procedure '" + sym + "'",
                 "set allow_foreign = true under [packages." + pkg_name +
                     "] in coax.toml (optionally with foreign_symbols = [\"" + sym + "\"]), or remove #foreign");
      } else {
        error_at(src, p->loc, "E0617",
                 "#foreign symbol '" + sym + "' in package '@" + pkg_name + "' is not in foreign_symbols allowlist",
                 "add \"" + sym + "\" to foreign_symbols under [packages." + pkg_name +
                     "] in coax.toml, or remove #foreign");
      }
      break;
    }
  };
  for (const ProcDecl *p : file->procs) check_proc(p);
  for (const ProcDecl *p : file->generics) check_proc(p);
  return ok;
}
} // namespace coax
