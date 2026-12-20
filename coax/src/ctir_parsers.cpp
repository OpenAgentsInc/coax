// Backend target artifact parsers (LLVM IR `.ll`, ARM64 `.s`, x86_64 `.s`, CUDA PTX `.ptx`,
// and compute SPIR-V `.spv` words) for `coax verify-codegen` (#33).

namespace coax {
namespace ctir_tv {

static std::string trim_ws(const std::string &s) {
  size_t a = 0, b = s.size();
  while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
  while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) --b;
  return s.substr(a, b - a);
}

static uint64_t trap_kind_from_text(const std::string &msg) {
  if (msg.find("assertion failed") != std::string::npos) return COAX_CTIR_TrapKind_ASSERT_FAILED;
  if (msg.find("overflow in '+'") != std::string::npos) return COAX_CTIR_TrapKind_OVERFLOW_ADD;
  if (msg.find("overflow in '-'") != std::string::npos) return COAX_CTIR_TrapKind_OVERFLOW_SUB;
  if (msg.find("overflow in '*'") != std::string::npos) return COAX_CTIR_TrapKind_OVERFLOW_MUL;
  if (msg.find("unary '-'") != std::string::npos) return COAX_CTIR_TrapKind_OVERFLOW_NEG;
  if (msg.find("overflow in '/'") != std::string::npos) return COAX_CTIR_TrapKind_OVERFLOW_DIV;
  if (msg.find("in '%'") != std::string::npos || msg.find("remainder by zero") != std::string::npos) return COAX_CTIR_TrapKind_REM_BY_ZERO;
  if (msg.find("division by zero") != std::string::npos) return COAX_CTIR_TrapKind_DIV_BY_ZERO;
  if (msg.find("shift") != std::string::npos) return COAX_CTIR_TrapKind_SHIFT_OUT_OF_RANGE;
  if (msg.find("index out of bounds") != std::string::npos) return COAX_CTIR_TrapKind_INDEX_OUT_OF_BOUNDS;
  if (msg.find("slice") != std::string::npos) return COAX_CTIR_TrapKind_SLICE_OUT_OF_BOUNDS;
  if (msg.find("cast") != std::string::npos) return COAX_CTIR_TrapKind_CAST_OUT_OF_RANGE;
  return COAX_CTIR_TrapKind_ASSERT_FAILED;
}

static std::map<std::string, uint64_t> collect_trap_strings(const std::string &text) {
  std::map<std::string, uint64_t> out;
  std::istringstream in(text);
  std::string line, cur_label;
  while (std::getline(in, line)) {
    std::string t = trim_ws(line);
    // LLVM IR: @.str.1 = private unnamed_addr constant [N x i8] c"...\00"
    if (!t.empty() && t[0] == '@') {
      size_t eq = t.find('=');
      size_t q1 = t.find("c\"", eq == std::string::npos ? 0 : eq);
      if (eq != std::string::npos && q1 != std::string::npos) {
        std::string sym = trim_ws(t.substr(0, eq));
        size_t q2 = t.rfind('"');
        if (q2 > q1 + 2) out[sym] = trap_kind_from_text(t.substr(q1 + 2, q2 - (q1 + 2)));
      }
    }
    // Strip assembly trailing comments (`; @.str.1` or `## @.str.1`) for label matching:
    std::string ts = t;
    if (ts.rfind(".asciz", 0) != 0 && ts.rfind(".string", 0) != 0) {
      size_t sc = ts.find(';');
      if (sc != std::string::npos) ts = trim_ws(ts.substr(0, sc));
      size_t hc = ts.find('#');
      if (hc != std::string::npos) ts = trim_ws(ts.substr(0, hc));
    }
    // Mach-O / ELF assembly: l_.str.1: / L_.str.1: / .L.str.1: followed by .asciz "..."
    if (!ts.empty() && ts.back() == ':' && (ts.rfind("l_.str", 0) == 0 || ts.rfind("L_.str", 0) == 0 || ts.rfind(".L.str", 0) == 0)) {
      cur_label = ts.substr(0, ts.size() - 1);
    } else if (!cur_label.empty() && (t.rfind(".asciz", 0) == 0 || t.rfind(".string", 0) == 0)) {
      size_t q1 = t.find('"'), q2 = t.rfind('"');
      if (q1 != std::string::npos && q2 > q1) out[cur_label] = trap_kind_from_text(t.substr(q1 + 1, q2 - q1 - 1));
      cur_label.clear();
    }
  }
  return out;
}

struct TargetIrBuild {
  uint32_t target = 0;
  int param_count = 0;
  int reg_count = 0;
  uint32_t ret_width = 0;
  uint32_t mem_elem_width = 0;
  int mem_len = 0;
  std::vector<uint32_t> reg_widths;
  std::vector<coax_t_TV_TargetInst> insts;

  void init_params(const std::vector<uint32_t> &pwidths, uint32_t ret_w, uint32_t mem_ew = 0, int mlen = 0) {
    param_count = (int)pwidths.size();
    reg_count = param_count;
    ret_width = ret_w;
    mem_elem_width = mem_ew;
    mem_len = mlen;
    reg_widths = pwidths;
    insts.clear();
  }

  int alloc(uint32_t w) {
    int r = reg_count++;
    reg_widths.push_back(w);
    return r;
  }

  int emit_const(uint32_t w, uint64_t imm) {
    int r = alloc(w);
    coax_t_TV_TargetInst ins{};
    ins.op = TV_TOP_CONST;
    ins.width = w;
    ins.dst = r;
    ins.a = ins.b = ins.c = -1;
    ins.imm = imm & CTIR_width_mask(w);
    insts.push_back(ins);
    return r;
  }

  int find_last_def(int r, size_t before_pc) const {
    for (size_t i = before_pc; i-- > 0;) {
      const auto &in = insts[i];
      if (in.op == TV_TOP_BR || in.op == TV_TOP_BR_COND) return -1;
      if (in.dst == r) return (int)i;
    }
    return -1;
  }

  bool overwritten_after(int r, size_t def_pc, size_t cur_pc) const {
    for (size_t i = def_pc + 1; i < cur_pc; ++i) {
      if (insts[i].dst == r) return true;
    }
    return false;
  }

  int unwrap_narrow_src(int r, uint32_t dst_w) const {
    for (const auto &in : insts) if (in.op == TV_TOP_BR || in.op == TV_TOP_BR_COND) return r;
    int cur = r;
    size_t bound_pc = insts.size();
    for (int step = 0; step < 12; ++step) {
      int di = find_last_def(cur, bound_pc);
      if (di < 0) break;
      const auto &in = insts[(size_t)di];
      if (in.op == TV_TOP_MOV && in.a >= 0 && !overwritten_after(in.a, (size_t)di, bound_pc)) {
        cur = in.a; bound_pc = (size_t)di; continue;
      }
      if ((in.op == TV_TOP_ZEXT || in.op == TV_TOP_SEXT) && in.a >= 0 &&
          reg_widths[(size_t)in.a] >= dst_w && !overwritten_after(in.a, (size_t)di, bound_pc)) {
        cur = in.a; bound_pc = (size_t)di; continue;
      }
      break;
    }
    return cur;
  }

  int emit_op(uint32_t op, uint32_t w, int a = -1, int b = -1, int c = -1, uint32_t flags = 0, uint64_t imm = 0) {
    if ((op >= TV_TOP_SHL && op <= TV_TOP_ASHR) && b >= 0 &&
        ((flags & TV_FLAG_MASK_W) || (flags & TV_FLAG_MASK_X86))) {
      int bi = find_last_def(b, insts.size());
      if (bi >= 0 && insts[(size_t)bi].op == TV_TOP_CONST && !overwritten_after(b, (size_t)bi, insts.size())) {
        uint64_t m = (flags & TV_FLAG_MASK_X86) ? (w == 64 ? 63ULL : 31ULL) : (uint64_t)(w - 1);
        uint64_t sh = insts[(size_t)bi].imm & m;
        if (sh < w) {
          b = emit_const(w, sh);
          flags = TV_FLAG_CLAMP_PTX;
        }
      }
    }
    if (op == TV_TOP_ADD && flags == 0 && a >= 0 && b >= 0) {
      bool any_br = false;
      for (const auto &in : insts) if (in.op == TV_TOP_BR || in.op == TV_TOP_BR_COND) { any_br = true; break; }
      if (!any_br) {
        std::vector<int> leaves;
        bool ok_tree = true;
        std::function<void(int, size_t)> collect_add = [&](int rx, size_t bpc) {
          int cur = rx;
          size_t cur_bpc = bpc;
          while (true) {
            int di = find_last_def(cur, cur_bpc);
            if (di >= 0 && insts[(size_t)di].op == TV_TOP_MOV && insts[(size_t)di].a >= 0 &&
                !overwritten_after(insts[(size_t)di].a, (size_t)di, cur_bpc)) {
              cur = insts[(size_t)di].a; cur_bpc = (size_t)di;
            } else break;
          }
          int di = find_last_def(cur, cur_bpc);
          if (di >= 0 && insts[(size_t)di].op == TV_TOP_ADD && insts[(size_t)di].flags == 0 && insts[(size_t)di].width == w &&
              !overwritten_after(insts[(size_t)di].a, (size_t)di, cur_bpc) &&
              !overwritten_after(insts[(size_t)di].b, (size_t)di, cur_bpc)) {
            collect_add(insts[(size_t)di].a, (size_t)di);
            collect_add(insts[(size_t)di].b, (size_t)di);
          } else if (overwritten_after(cur, cur_bpc, insts.size())) {
            ok_tree = false;
          } else {
            leaves.push_back(cur);
          }
        };
        collect_add(a, insts.size());
        collect_add(b, insts.size());
        if (ok_tree && leaves.size() > 2) {
          std::sort(leaves.begin(), leaves.end());
          int acc = leaves[0];
          for (size_t i = 1; i < leaves.size(); ++i) {
            int r = alloc(w);
            coax_t_TV_TargetInst ins{};
            ins.op = TV_TOP_ADD; ins.width = w; ins.dst = r; ins.a = acc; ins.b = leaves[i]; ins.c = -1;
            insts.push_back(ins);
            acc = r;
          }
          return acc;
        }
      }
    }
    int r = alloc(w);
    coax_t_TV_TargetInst ins{};
    ins.op = op;
    ins.width = w;
    ins.flags = flags;
    ins.dst = r;
    ins.a = a;
    ins.b = b;
    ins.c = c;
    ins.imm = imm;
    insts.push_back(ins);
    return r;
  }

  int emit_void(uint32_t op, int a = -1, int b = -1, int c = -1, uint64_t imm = 0, uint32_t w = 0) {
    int pc = (int)insts.size();
    coax_t_TV_TargetInst ins{};
    ins.op = op;
    ins.width = w;
    ins.dst = -1;
    ins.a = a;
    ins.b = b;
    ins.c = c;
    ins.imm = imm;
    insts.push_back(ins);
    return pc;
  }

  int ensure_width(int r, uint32_t dst_w, bool is_signed = false) {
    if (r < 0 || (size_t)r >= reg_widths.size()) return -1;
    uint32_t sw = reg_widths[(size_t)r];
    if (sw == dst_w) return r;
    if (dst_w < sw) {
      int ur = unwrap_narrow_src(r, dst_w);
      if (reg_widths[(size_t)ur] == dst_w) return ur;
      return emit_op(TV_TOP_TRUNC, dst_w, ur);
    }
    return emit_op(is_signed ? TV_TOP_SEXT : TV_TOP_ZEXT, dst_w, r);
  }

  void compact() {
    // Iterative backward dead-instruction elimination (preserving all branches, traps, stores, returns, and flagged ops)
    bool changed = true;
    while (changed) {
      changed = false;
      int n = (int)insts.size();
      std::vector<bool> jump_tgt((size_t)n + 1, false);
      for (const auto &in : insts) {
        if (in.op == TV_TOP_BR && in.b >= 0 && in.b <= n) jump_tgt[(size_t)in.b] = true;
        if (in.op == TV_TOP_BR_COND) {
          if (in.b >= 0 && in.b <= n) jump_tgt[(size_t)in.b] = true;
          if (in.c >= 0 && in.c <= n) jump_tgt[(size_t)in.c] = true;
        }
      }
      // Conservative liveness: if there are no jumps, track exact overwrite; with jumps, drop defs never read anywhere.
      bool has_jumps = false;
      for (bool jt : jump_tgt) if (jt) has_jumps = true;
      std::vector<bool> keep((size_t)n, true);
      if (!has_jumps) {
        std::vector<bool> live((size_t)reg_count, false);
        for (int pc = n - 1; pc >= 0; --pc) {
          const auto &in = insts[(size_t)pc];
          bool side = (in.op == TV_TOP_BR || in.op == TV_TOP_BR_COND || in.op == TV_TOP_RET ||
                       in.op == TV_TOP_TRAP_IF || in.op == TV_TOP_STORE || in.op == TV_TOP_LOAD ||
                       in.op == TV_TOP_UDIV || in.op == TV_TOP_SDIV || in.op == TV_TOP_UREM || in.op == TV_TOP_SREM ||
                       in.flags != 0);
          if (!side && in.dst >= param_count && !live[(size_t)in.dst]) {
            keep[(size_t)pc] = false;
            changed = true;
            continue;
          }
          if (in.dst >= 0 && in.dst < reg_count) live[(size_t)in.dst] = false;
          for (int opnd : {in.a, in.b, in.c}) {
            if (opnd >= 0 && opnd < reg_count && !(in.op == TV_TOP_BR && opnd == in.b)) live[(size_t)opnd] = true;
          }
        }
      } else {
        std::vector<bool> ever_read((size_t)reg_count, false);
        for (const auto &in : insts) {
          if (in.op == TV_TOP_BR) continue;
          if (in.op == TV_TOP_BR_COND) { if (in.a >= 0) ever_read[(size_t)in.a] = true; continue; }
          for (int opnd : {in.a, in.b, in.c}) if (opnd >= 0 && opnd < reg_count) ever_read[(size_t)opnd] = true;
        }
        for (int pc = 0; pc < n; ++pc) {
          const auto &in = insts[(size_t)pc];
          bool side = (in.op == TV_TOP_BR || in.op == TV_TOP_BR_COND || in.op == TV_TOP_RET ||
                       in.op == TV_TOP_TRAP_IF || in.op == TV_TOP_STORE || in.op == TV_TOP_LOAD ||
                       in.op == TV_TOP_UDIV || in.op == TV_TOP_SDIV || in.op == TV_TOP_UREM || in.op == TV_TOP_SREM ||
                       in.flags != 0);
          if (!side && in.dst >= param_count && !ever_read[(size_t)in.dst]) {
            keep[(size_t)pc] = false;
            changed = true;
          }
        }
      }
      if (changed) {
        std::vector<int> new_pc((size_t)n + 1, 0);
        std::vector<coax_t_TV_TargetInst> next_insts;
        for (int pc = 0; pc < n; ++pc) {
          new_pc[(size_t)pc] = (int)next_insts.size();
          if (keep[(size_t)pc]) next_insts.push_back(insts[(size_t)pc]);
        }
        new_pc[(size_t)n] = (int)next_insts.size();
        for (auto &in : next_insts) {
          if (in.op == TV_TOP_BR && in.b >= 0 && in.b <= n) in.b = new_pc[(size_t)in.b];
          if (in.op == TV_TOP_BR_COND) {
            if (in.b >= 0 && in.b <= n) in.b = new_pc[(size_t)in.b];
            if (in.c >= 0 && in.c <= n) in.c = new_pc[(size_t)in.c];
          }
        }
        insts.swap(next_insts);
      }
    }
    // Compact register IDs >= param_count
    std::vector<int> rmap((size_t)reg_count, -1);
    std::vector<uint32_t> next_rw;
    for (int r = 0; r < param_count; ++r) { rmap[(size_t)r] = r; next_rw.push_back(reg_widths[(size_t)r]); }
    auto touch = [&](int r) {
      if (r >= param_count && r < reg_count && rmap[(size_t)r] < 0) {
        rmap[(size_t)r] = (int)next_rw.size();
        next_rw.push_back(reg_widths[(size_t)r]);
      }
    };
    for (const auto &in : insts) {
      if (in.dst >= 0) touch(in.dst);
      if (in.op == TV_TOP_BR) continue;
      if (in.op == TV_TOP_BR_COND) { touch(in.a); continue; }
      touch(in.a); touch(in.b); touch(in.c);
    }
    for (auto &in : insts) {
      if (in.dst >= 0) in.dst = rmap[(size_t)in.dst];
      if (in.op == TV_TOP_BR) continue;
      if (in.op == TV_TOP_BR_COND) { if (in.a >= 0) in.a = rmap[(size_t)in.a]; continue; }
      if (in.a >= 0) in.a = rmap[(size_t)in.a];
      if (in.b >= 0) in.b = rmap[(size_t)in.b];
      if (in.c >= 0) in.c = rmap[(size_t)in.c];
    }
    reg_count = (int)next_rw.size();
    reg_widths.swap(next_rw);
  }
};

static uint32_t parse_llvm_ty_width(const std::string &ty) {
  if (ty == "i1") return 1;
  if (ty == "i8") return 8;
  if (ty == "i16") return 16;
  if (ty == "i32" || ty == "float") return 32;
  if (ty == "i64" || ty == "double" || ty == "ptr") return 64;
  return 0;
}

static std::string strip_llvm_comment(const std::string &line) {
  size_t semi = line.find(';');
  std::string s = semi == std::string::npos ? line : line.substr(0, semi);
  size_t meta = s.find(", !");
  if (meta != std::string::npos) s = s.substr(0, meta);
  return trim_ws(s);
}

static std::vector<std::string> split_ws(const std::string &s) {
  std::vector<std::string> out;
  std::istringstream iss(s);
  std::string tok;
  while (iss >> tok) out.push_back(tok);
  return out;
}

static std::string clean_tok(std::string s) {
  while (!s.empty() && (s.back() == ',' || s.back() == ')' || s.back() == '(')) s.pop_back();
  while (!s.empty() && s.front() == '(') s.erase(s.begin());
  return s;
}

static bool parse_int_const(const std::string &tok, uint32_t w, uint64_t *out) {
  if (tok == "true") { *out = 1; return true; }
  if (tok == "false" || tok == "zeroinitializer" || tok == "null") { *out = 0; return true; }
  if (tok.rfind("0x", 0) == 0 || tok.rfind("0X", 0) == 0) {
    char *end = nullptr;
    uint64_t v = strtoull(tok.c_str(), &end, 16);
    if (end && *end == '\0') {
      if (w == 32 && tok.size() == 18 && v > 0xffffffffULL) {
        // LLVM writes 32-bit float hex constants as 64-bit IEEE double hex!
        double dv = 0;
        memcpy(&dv, &v, 8);
        float fv = (float)dv;
        uint32_t b32 = 0;
        memcpy(&b32, &fv, 4);
        *out = b32;
      } else {
        *out = v & CTIR_width_mask(w);
      }
      return true;
    }
  }
  char *end = nullptr;
  if (!tok.empty() && (tok[0] == '-' || isdigit((unsigned char)tok[0]))) {
    if (tok.find('.') != std::string::npos || tok.find('e') != std::string::npos || tok.find('E') != std::string::npos) {
      double dv = strtod(tok.c_str(), &end);
      if (end && *end == '\0') {
        if (w == 32) { float fv = (float)dv; uint32_t b32 = 0; memcpy(&b32, &fv, 4); *out = b32; }
        else { uint64_t b64 = 0; memcpy(&b64, &dv, 8); *out = b64; }
        return true;
      }
    }
    if (tok[0] == '-') {
      long long sv = strtoll(tok.c_str(), &end, 10);
      if (end && *end == '\0') { *out = (uint64_t)sv & CTIR_width_mask(w); return true; }
    } else {
      unsigned long long uv = strtoull(tok.c_str(), &end, 10);
      if (end && *end == '\0') { *out = (uint64_t)uv & CTIR_width_mask(w); return true; }
    }
  }
  return false;
}

struct LlvmBasicBlock {
  std::string label;
  std::vector<std::string> phis;
  std::vector<std::string> insts;
};

template <typename ResolveFn>
static bool parse_llvm_assign_inst(
    const std::string &il, const std::vector<std::string> &tks, int mem_len, TargetIrBuild *tb,
    std::map<std::string, int> &ssa_reg, std::map<std::string, std::pair<int, int>> &ovf_pair,
    std::map<std::string, int> &slice_agg_param, std::map<std::string, int> &ptr_idx_reg,
    std::map<std::string, int> &alloca_reg, std::map<std::string, uint32_t> &alloca_w,
    ResolveFn &resolve_val) {
  if (tks.size() < 3 || tks[1] != "=") return false;
  std::string dst = tks[0];
  std::string op = tks[2];

  if (op == "alloca" && tks.size() >= 4) {
    uint32_t aw = parse_llvm_ty_width(clean_tok(tks[3]));
    if (!aw) {
      // struct coax_v_* alloca at -O0: [2 x i64] / %struct
      return false;
    }
    alloca_reg[dst] = tb->emit_const(aw, 0);
    alloca_w[dst] = aw;
    return true;
  }
  if (op == "load" && tks.size() >= 5) {
    uint32_t lw = parse_llvm_ty_width(clean_tok(tks[3]));
    std::string ptok = clean_tok(tks[5]);
    if (!lw) return false;
    if (alloca_reg.count(ptok)) {
      ssa_reg[dst] = tb->emit_op(TV_TOP_MOV, lw, alloca_reg[ptok]);
      return true;
    }
    if (ptr_idx_reg.count(ptok)) {
      int ir = ptr_idx_reg[ptok];
      if (ir == -2) ir = tb->emit_const(64, 0);
      ssa_reg[dst] = tb->emit_op(TV_TOP_LOAD, lw, 0, ir);
      return true;
    }
    return false;
  }
  if (op == "inttoptr" && tks.size() >= 6) {
    std::string src = clean_tok(tks[4]);
    if (ptr_idx_reg.count(src)) { ptr_idx_reg[dst] = ptr_idx_reg[src]; return true; }
    return false;
  }
  if (op == "getelementptr") {
    // getelementptr [inbounds] [nuw] <ety>, ptr %base, <ity> %idx
    size_t pi = 3;
    while (pi < tks.size() && (tks[pi] == "inbounds" || tks[pi] == "nuw" || tks[pi] == "nsw")) ++pi;
    if (pi + 4 >= tks.size()) return false;
    std::string base_ptr = clean_tok(tks[pi + 2]);
    uint32_t iw = parse_llvm_ty_width(clean_tok(tks[pi + 3]));
    int ir = resolve_val(tks[pi + 4], iw ? iw : 64);
    if (!ptr_idx_reg.count(base_ptr) || ir < 0) return false;
    int ir64 = tb->ensure_width(ir, 64, true);
    int prev = ptr_idx_reg[base_ptr];
    ptr_idx_reg[dst] = (prev == -2) ? ir64 : tb->emit_op(TV_TOP_ADD, 64, prev, ir64);
    return true;
  }
  if (op == "extractvalue") {
    std::string idx_s = clean_tok(tks.back());
    int idx = atoi(idx_s.c_str());
    for (size_t k = 3; k + 1 < tks.size(); ++k) {
      std::string cand = clean_tok(tks[k]);
      if (ovf_pair.count(cand)) {
        ssa_reg[dst] = (idx == 0) ? ovf_pair[cand].first : ovf_pair[cand].second;
        return true;
      }
      if (slice_agg_param.count(cand)) {
        if (idx == 0) ptr_idx_reg[dst] = -2;
        else ssa_reg[dst] = tb->emit_const(64, (uint64_t)mem_len);
        return true;
      }
    }
    return false;
  }
  if (op == "tail" || op == "call") {
    size_t at_pos = il.find("@llvm.");
    if (at_pos == std::string::npos) return false;
    size_t lp = il.find('(', at_pos), rp = il.rfind(')');
    if (lp == std::string::npos || rp == std::string::npos) return false;
    std::string callee = il.substr(at_pos, lp - at_pos);
    std::string args_s = il.substr(lp + 1, rp - lp - 1);
    std::vector<std::string> parts;
    std::stringstream ss(args_s);
    std::string item;
    while (std::getline(ss, item, ',')) parts.push_back(trim_ws(item));

    auto parse_typed_arg = [&](const std::string &p, uint32_t *w_out) -> int {
      auto pt = split_ws(p);
      if (pt.size() < 2) return -1;
      uint32_t w = parse_llvm_ty_width(pt[0]);
      if (w_out) *w_out = w;
      return resolve_val(pt.back(), w);
    };

    if (callee.find(".with.overflow.") != std::string::npos && parts.size() == 2) {
      uint32_t w = 0;
      int ra = parse_typed_arg(parts[0], &w), rb = parse_typed_arg(parts[1], nullptr);
      if (ra < 0 || rb < 0 || !w) return false;
      bool is_s = callee.find("sadd.") != std::string::npos || callee.find("ssub.") != std::string::npos || callee.find("smul.") != std::string::npos;
      uint32_t bop = callee.find("add.") != std::string::npos ? TV_TOP_ADD : callee.find("sub.") != std::string::npos ? TV_TOP_SUB : TV_TOP_MUL;
      uint64_t oimm = bop == TV_TOP_ADD ? 0 : bop == TV_TOP_SUB ? 1 : 2;
      int vr = tb->emit_op(bop, w, ra, rb);
      int or_r = tb->emit_op(is_s ? TV_TOP_OVF_S : TV_TOP_OVF_U, 1, ra, rb, -1, 0, oimm);
      ovf_pair[dst] = {vr, or_r};
      return true;
    }
    if ((callee.rfind("@llvm.fshl.", 0) == 0 || callee.rfind("@llvm.fshr.", 0) == 0) && parts.size() == 3) {
      uint32_t w = 0;
      int ra = parse_typed_arg(parts[0], &w), rb = parse_typed_arg(parts[1], nullptr), rc = parse_typed_arg(parts[2], nullptr);
      if (ra < 0 || rb < 0 || rc < 0 || !w) return false;
      bool is_left = callee.rfind("@llvm.fshl.", 0) == 0;
      int m1 = tb->emit_const(w, w - 1);
      int sh = tb->emit_op(TV_TOP_AND, w, rc, m1);
      int z = tb->emit_const(w, 0);
      int is_z = tb->emit_op(TV_TOP_ICMP, 1, sh, z, -1, 0, 0);
      int mw = tb->emit_const(w, w);
      int csh = tb->emit_op(TV_TOP_AND, w, tb->emit_op(TV_TOP_SUB, w, mw, sh), m1);
      int hi = is_left ? tb->emit_op(TV_TOP_SHL, w, ra, sh, -1, TV_FLAG_MASK_W) : tb->emit_op(TV_TOP_LSHR, w, rb, sh, -1, TV_FLAG_MASK_W);
      int lo = is_left ? tb->emit_op(TV_TOP_LSHR, w, rb, csh, -1, TV_FLAG_MASK_W) : tb->emit_op(TV_TOP_SHL, w, ra, csh, -1, TV_FLAG_MASK_W);
      int comb = tb->emit_op(TV_TOP_OR, w, hi, lo);
      ssa_reg[dst] = tb->emit_op(TV_TOP_SELECT, w, is_z, is_left ? ra : rb, comb);
      return true;
    }
    if ((callee.rfind("@llvm.smin.", 0) == 0 || callee.rfind("@llvm.smax.", 0) == 0 ||
         callee.rfind("@llvm.umin.", 0) == 0 || callee.rfind("@llvm.umax.", 0) == 0) && parts.size() == 2) {
      uint32_t w = 0;
      int ra = parse_typed_arg(parts[0], &w), rb = parse_typed_arg(parts[1], nullptr);
      if (ra < 0 || rb < 0 || !w) return false;
      bool is_s = callee[6] == 's', is_min = callee.substr(7, 3) == "min";
      int cmp = tb->emit_op(TV_TOP_ICMP, 1, ra, rb, -1, 0, is_s ? 4 : 2); // SLT or ULT
      ssa_reg[dst] = tb->emit_op(TV_TOP_SELECT, w, cmp, is_min ? ra : rb, is_min ? rb : ra);
      return true;
    }
    return false;
  }

  // Standard SSA operations: %dst = <op> [flags...] <ty> ...
  size_t ti = 3;
  uint32_t flags = 0;
  while (ti < tks.size()) {
    const std::string &f = tks[ti];
    if (f == "nsw") { flags |= TV_FLAG_NSW; ++ti; }
    else if (f == "nuw") { flags |= TV_FLAG_NUW; ++ti; }
    else if (f == "exact" || f == "nneg" || f == "disjoint" || f == "samesign") { ++ti; }
    else if (f == "fast" || f == "reassoc" || f == "contract" || f == "afn" || f == "arcp") { flags |= TV_FLAG_FASTMATH; ++ti; }
    else if (f == "nnan" || f == "ninf" || f == "nsz") { ++ti; }
    else break;
  }
  if (op == "icmp" || op == "fcmp") {
    if (ti + 3 >= tks.size()) return false;
    std::string pred = tks[ti];
    uint32_t ow = parse_llvm_ty_width(tks[ti + 1]);
    int ra = resolve_val(tks[ti + 2], ow), rb = resolve_val(tks[ti + 3], ow);
    if (!ow || ra < 0 || rb < 0) return false;
    if (op == "icmp") {
      bool swp = false;
      uint64_t imm = 0;
      if (pred == "eq") imm = 0;
      else if (pred == "ne") imm = 1;
      else if (pred == "ult") imm = 2;
      else if (pred == "ule") imm = 3;
      else if (pred == "slt") imm = 4;
      else if (pred == "sle") imm = 5;
      else if (pred == "ugt") { imm = 2; swp = true; }
      else if (pred == "uge") { imm = 3; swp = true; }
      else if (pred == "sgt") { imm = 4; swp = true; }
      else if (pred == "sge") { imm = 5; swp = true; }
      else return false;
      ssa_reg[dst] = tb->emit_op(TV_TOP_ICMP, 1, swp ? rb : ra, swp ? ra : rb, -1, 0, imm);
      return true;
    }
    uint64_t fimm = pred == "oeq" ? 5 : (pred == "une" || pred == "one") ? 6 : pred == "olt" ? 7 : pred == "ole" ? 8 : pred == "ogt" ? 9 : pred == "oge" ? 10 : 99;
    if (fimm == 99) return false;
    ssa_reg[dst] = tb->emit_op(TV_TOP_FP_OP, 1, ra, rb, -1, flags, fimm);
    return true;
  }
  if (op == "select") {
    if (tks.size() < 9 || tks[ti] != "i1") return false;
    int rc = resolve_val(tks[ti + 1], 1);
    uint32_t vw = parse_llvm_ty_width(tks[ti + 2]);
    int rt = resolve_val(tks[ti + 3], vw);
    int rf = resolve_val(tks[ti + 5], vw);
    if (rc < 0 || !vw || rt < 0 || rf < 0) return false;
    ssa_reg[dst] = tb->emit_op(TV_TOP_SELECT, vw, rc, rt, rf);
    return true;
  }
  if (op == "zext" || op == "sext" || op == "trunc" || op == "bitcast") {
    if (ti + 3 >= tks.size()) return false;
    uint32_t sw = parse_llvm_ty_width(tks[ti]);
    int ra = resolve_val(tks[ti + 1], sw);
    uint32_t dw = parse_llvm_ty_width(tks[ti + 3]);
    if (!sw || !dw || ra < 0) return false;
    uint32_t cop = op == "bitcast" ? TV_TOP_MOV : op == "trunc" ? TV_TOP_TRUNC : op == "sext" ? TV_TOP_SEXT : TV_TOP_ZEXT;
    ssa_reg[dst] = tb->emit_op(cop, dw, ra);
    return true;
  }
  if (op == "fneg" && ti + 1 < tks.size()) {
    uint32_t w = parse_llvm_ty_width(tks[ti]);
    int ra = resolve_val(tks[ti + 1], w);
    if (!w || ra < 0) return false;
    ssa_reg[dst] = tb->emit_op(TV_TOP_FP_OP, w, ra, -1, -1, flags, 4);
    return true;
  }
  if (ti + 2 >= tks.size()) return false;
  uint32_t w = parse_llvm_ty_width(tks[ti]);
  int ra = resolve_val(tks[ti + 1], w), rb = resolve_val(tks[ti + 2], w);
  if (!w || ra < 0 || rb < 0) return false;
  if (op == "fadd" || op == "fsub" || op == "fmul" || op == "fdiv") {
    uint64_t fimm = op == "fadd" ? 0 : op == "fsub" ? 1 : op == "fmul" ? 2 : 3;
    ssa_reg[dst] = tb->emit_op(TV_TOP_FP_OP, w, ra, rb, -1, flags, fimm);
    return true;
  }
  uint32_t bop = op == "add" ? TV_TOP_ADD : op == "sub" ? TV_TOP_SUB : op == "mul" ? TV_TOP_MUL
               : op == "udiv" ? TV_TOP_UDIV : op == "sdiv" ? TV_TOP_SDIV : op == "urem" ? TV_TOP_UREM : op == "srem" ? TV_TOP_SREM
               : op == "shl" ? TV_TOP_SHL : op == "lshr" ? TV_TOP_LSHR : op == "ashr" ? TV_TOP_ASHR
               : op == "and" ? TV_TOP_AND : op == "or" ? TV_TOP_OR : op == "xor" ? TV_TOP_XOR : 0;
  if (!bop) return false;
  // Note: `or disjoint` in LLVM 18+ has no NSW/NUW overflow poison; only add/sub/mul carry NSW/NUW!
  uint32_t keep_flags = (bop >= TV_TOP_ADD && bop <= TV_TOP_MUL) ? (flags & (TV_FLAG_NSW | TV_FLAG_NUW)) : 0;
  ssa_reg[dst] = tb->emit_op(bop, w, ra, rb, -1, keep_flags);
  return true;
}

static bool parse_llvm_ir_func(const std::string &ll_text, const std::string &fn_sym,
                               const ProcDecl *proc, int mem_len, TargetIrBuild *tb) {
  auto trap_map = collect_trap_strings(ll_text);
  std::istringstream in(ll_text);
  std::string line, header;
  std::vector<std::string> body_lines;
  bool in_fn = false;
  std::string needle1 = "@" + fn_sym + "(", needle2 = "@\"" + fn_sym + "\"(";
  while (std::getline(in, line)) {
    if (!in_fn) {
      if (line.rfind("define ", 0) == 0 && (line.find(needle1) != std::string::npos || line.find(needle2) != std::string::npos)) {
        header = line;
        in_fn = true;
      }
    } else {
      if (!line.empty() && line[0] == '}') break;
      body_lines.push_back(line);
    }
  }
  if (!in_fn) return false;

  // Map Coax parameters to TargetIrBuild parameter registers:
  std::vector<uint32_t> pwidths;
  uint32_t mem_ew = 0;
  for (const Param &prm : proc->params) {
    coax_t_CTIR_TypeTag ptag = COAX_CTIR_TypeTag_VOID;
    if (!type_to_ctir(prm.type, &ptag)) return false;
    if (ptag == COAX_CTIR_TypeTag_SLICE) {
      pwidths.push_back(64);
      coax_t_CTIR_TypeTag et = COAX_CTIR_TypeTag_VOID;
      if (slice_elem_ctir(prm.type, &et, nullptr)) mem_ew = CTIR_type_bits(et);
    } else {
      pwidths.push_back(CTIR_type_bits(ptag));
    }
  }
  coax_t_CTIR_TypeTag rtag = COAX_CTIR_TypeTag_VOID;
  if (!type_to_ctir(proc->ret, &rtag)) return false;
  uint32_t ret_w = rtag == COAX_CTIR_TypeTag_VOID ? 0 : CTIR_type_bits(rtag);
  tb->target = TV_TARGET_LLVM;
  tb->init_params(pwidths, ret_w, mem_ew, mem_ew ? mem_len : 0);

  // Parse LLVM parameter token list inside (...) of `define ... @fn(...)`:
  size_t lp = header.find(needle1);
  if (lp == std::string::npos) lp = header.find(needle2);
  lp = header.find('(', lp);
  size_t rp = header.rfind(')');
  if (lp == std::string::npos || rp == std::string::npos || rp < lp) return false;
  std::string plist = header.substr(lp + 1, rp - lp - 1);

  std::vector<std::string> raw_args;
  {
    int brk = 0;
    std::string cur;
    for (char ch : plist) {
      if (ch == '[' || ch == '{') brk++;
      else if (ch == ']' || ch == '}') brk--;
      if (ch == ',' && brk == 0) { raw_args.push_back(trim_ws(cur)); cur.clear(); }
      else cur.push_back(ch);
    }
    if (!trim_ws(cur).empty()) raw_args.push_back(trim_ws(cur));
  }

  std::map<std::string, int> ssa_reg;
  std::map<std::string, std::pair<int, int>> ovf_pair; // %agg -> (val_reg, ovf_reg)
  std::map<std::string, int> slice_agg_param;          // %agg -> param index for [2 x i64] slice
  std::map<std::string, int> ptr_idx_reg;              // %ptr -> index_reg (in slice 0)
  std::map<std::string, int> alloca_reg;               // %alloc -> mutable reg
  std::map<std::string, uint32_t> alloca_w;

  size_t raw_i = 0;
  int unnamed_counter = 0;
  for (int32_t pi = 0; pi < proc->params.count; ++pi) {
    if (raw_i >= raw_args.size()) return false;
    coax_t_CTIR_TypeTag ptag = COAX_CTIR_TypeTag_VOID;
    type_to_ctir(proc->params[pi].type, &ptag);
    auto extract_name = [&](const std::string &arg_s) {
      auto tks = split_ws(arg_s);
      for (size_t k = tks.size(); k-- > 0;) {
        if (!tks[k].empty() && tks[k][0] == '%') return clean_tok(tks[k]);
      }
      return "%" + std::to_string(unnamed_counter++);
    };
    if (ptag == COAX_CTIR_TypeTag_SLICE) {
      if (raw_args[raw_i].find("[2 x i64]") != std::string::npos || raw_args[raw_i].find("{") != std::string::npos) {
        std::string nm = extract_name(raw_args[raw_i++]);
        slice_agg_param[nm] = pi;
      } else if (raw_i + 1 < raw_args.size()) {
        std::string p_data = extract_name(raw_args[raw_i++]);
        std::string p_cnt = extract_name(raw_args[raw_i++]);
        ptr_idx_reg[p_data] = -2; // base pointer (index 0)
        ssa_reg[p_cnt] = -3;      // slice length sentinel
      } else {
        return false;
      }
    } else {
      std::string nm = extract_name(raw_args[raw_i++]);
      ssa_reg[nm] = pi;
      if (!nm.empty() && nm[0] == '%' && isdigit((unsigned char)nm[1])) {
        int v = atoi(nm.c_str() + 1);
        if (v >= unnamed_counter) unnamed_counter = v + 1;
      }
    }
  }

  // Split body_lines into basic blocks:
  std::vector<LlvmBasicBlock> bbs;
  bbs.push_back({"%" + std::to_string(unnamed_counter), {}, {}});
  bool first_bb_named = false;
  for (const std::string &raw_l : body_lines) {
    std::string l = strip_llvm_comment(raw_l);
    if (l.empty()) continue;
    if (l.back() == ':' && l.find(' ') == std::string::npos && l.find('=') == std::string::npos) {
      std::string lbl = "%" + l.substr(0, l.size() - 1);
      if (!first_bb_named && bbs.size() == 1 && bbs[0].insts.empty() && bbs[0].phis.empty()) {
        bbs[0].label = lbl;
        first_bb_named = true;
      } else {
        bbs.push_back({lbl, {}, {}});
      }
      continue;
    }
    first_bb_named = true;
    if (l.find("= phi ") != std::string::npos) bbs.back().phis.push_back(l);
    else bbs.back().insts.push_back(l);
  }

  std::map<std::string, size_t> bb_idx;
  for (size_t i = 0; i < bbs.size(); ++i) bb_idx[bbs[i].label] = i;

  // Pre-allocate mutable registers for any phi nodes across blocks:
  struct PhiEdge { std::string dst; uint32_t w; std::string val_tok; };
  std::map<std::pair<size_t, size_t>, std::vector<PhiEdge>> edge_copies;
  for (size_t bi = 0; bi < bbs.size(); ++bi) {
    for (const std::string &pl : bbs[bi].phis) {
      size_t eq = pl.find('=');
      std::string dst = trim_ws(pl.substr(0, eq));
      auto tks = split_ws(trim_ws(pl.substr(eq + 1)));
      if (tks.size() < 2) return false;
      uint32_t pw = parse_llvm_ty_width(tks[1]);
      if (!pw) return false;
      ssa_reg[dst] = tb->emit_const(pw, 0);
      size_t pos = pl.find('[');
      while (pos != std::string::npos) {
        size_t rb = pl.find(']', pos);
        if (rb == std::string::npos) break;
        std::string inside = pl.substr(pos + 1, rb - pos - 1);
        size_t cm = inside.find(',');
        if (cm != std::string::npos) {
          std::string vtok = trim_ws(inside.substr(0, cm));
          std::string btok = trim_ws(inside.substr(cm + 1));
          auto it = bb_idx.find(btok);
          if (it != bb_idx.end()) edge_copies[{it->second, bi}].push_back({dst, pw, vtok});
        }
        pos = pl.find('[', rb + 1);
      }
    }
  }

  auto resolve_val = [&](const std::string &tok_raw, uint32_t w) -> int {
    std::string tok = clean_tok(tok_raw);
    auto it = ssa_reg.find(tok);
    if (it != ssa_reg.end()) {
      if (it->second == -3) return tb->emit_const(w, (uint64_t)mem_len);
      return it->second;
    }
    uint64_t cv = 0;
    if (parse_int_const(tok, w, &cv)) return tb->emit_const(w, cv);
    return -1;
  };

  auto emit_phi_copies = [&](size_t from_b, size_t to_b) -> bool {
    auto it = edge_copies.find({from_b, to_b});
    if (it == edge_copies.end()) return true;
    std::vector<std::pair<int, int>> moves;
    for (const PhiEdge &pe : it->second) {
      int sr = resolve_val(pe.val_tok, pe.w);
      if (sr < 0) return false;
      int tmp = tb->emit_op(TV_TOP_MOV, pe.w, sr);
      moves.push_back({ssa_reg[pe.dst], tmp});
    }
    for (auto &mv : moves) {
      coax_t_TV_TargetInst ins{};
      ins.op = TV_TOP_MOV;
      ins.width = tb->reg_widths[(size_t)mv.first];
      ins.dst = mv.first;
      ins.a = mv.second;
      ins.b = ins.c = -1;
      tb->insts.push_back(ins);
    }
    return true;
  };

  std::vector<int> bb_start_pc(bbs.size(), -1);
  struct BrPatch { int pc; bool cond; size_t from_b; size_t b_true; size_t b_false; };
  std::vector<BrPatch> patches;

  for (size_t bi = 0; bi < bbs.size(); ++bi) {
    bb_start_pc[bi] = (int)tb->insts.size();
    for (const std::string &il : bbs[bi].insts) {
      auto tks = split_ws(il);
      if (tks.empty()) continue;

      if (tks[0] == "unreachable") {
        tb->emit_void(TV_TOP_RET, ret_w == 0 ? -1 : tb->emit_const(ret_w, 0));
        continue;
      }
      if (tks[0] == "ret") {
        if (tks.size() >= 2 && tks[1] == "void") {
          tb->emit_void(TV_TOP_RET, -1);
        } else if (tks.size() >= 3) {
          uint32_t rw = parse_llvm_ty_width(tks[1]);
          int vr = resolve_val(tks[2], rw);
          if (vr < 0) return false;
          tb->emit_void(TV_TOP_RET, vr);
        } else return false;
        continue;
      }
      if (tks[0] == "br") {
        if (tks[1] == "label") {
          std::string lbl = clean_tok(tks[2]);
          if (!bb_idx.count(lbl)) return false;
          size_t dst_b = bb_idx[lbl];
          if (dst_b <= bi) return false; // cyclic loop not unrolled
          if (!emit_phi_copies(bi, dst_b)) return false;
          int pc = tb->emit_void(TV_TOP_BR, -1, 0);
          patches.push_back({pc, false, bi, dst_b, 0});
        } else if (tks[1] == "i1" && tks.size() >= 7) {
          int cr = resolve_val(tks[2], 1);
          std::string lt = clean_tok(tks[4]), lf = clean_tok(tks[6]);
          if (cr < 0 || !bb_idx.count(lt) || !bb_idx.count(lf)) return false;
          size_t bt = bb_idx[lt], bf = bb_idx[lf];
          if (bt <= bi || bf <= bi) return false;
          int br_pc = tb->emit_void(TV_TOP_BR_COND, cr, 0, 0);
          int t_tramp = (int)tb->insts.size();
          if (!emit_phi_copies(bi, bt)) return false;
          int jt_pc = tb->emit_void(TV_TOP_BR, -1, 0);
          int f_tramp = (int)tb->insts.size();
          if (!emit_phi_copies(bi, bf)) return false;
          int jf_pc = tb->emit_void(TV_TOP_BR, -1, 0);
          tb->insts[(size_t)br_pc].b = t_tramp;
          tb->insts[(size_t)br_pc].c = f_tramp;
          patches.push_back({jt_pc, false, bi, bt, 0});
          patches.push_back({jf_pc, false, bi, bf, 0});
        } else return false;
        continue;
      }
      if ((tks[0] == "tail" || tks[0] == "call") && il.find("@coax_trap") != std::string::npos) {
        uint64_t tk = COAX_CTIR_TrapKind_ASSERT_FAILED;
        for (const auto &kv : trap_map) {
          if (il.find(kv.first + ")") != std::string::npos || il.find(kv.first + ",") != std::string::npos || il.find(kv.first + " ") != std::string::npos) {
            tk = kv.second;
            break;
          }
        }
        int tr = tb->emit_const(1, 1);
        tb->emit_void(TV_TOP_TRAP_IF, tr, -1, -1, tk);
        continue;
      }
      if (tks[0] == "store") {
        uint32_t vw = parse_llvm_ty_width(tks[1]);
        int vr = resolve_val(tks[2], vw);
        std::string ptok = clean_tok(tks[4]);
        if (vr < 0) return false;
        if (alloca_reg.count(ptok)) {
          coax_t_TV_TargetInst mv{};
          mv.op = TV_TOP_MOV;
          mv.width = vw;
          mv.dst = alloca_reg[ptok];
          mv.a = vr;
          mv.b = mv.c = -1;
          tb->insts.push_back(mv);
          continue;
        }
        if (ptr_idx_reg.count(ptok)) {
          int ir = ptr_idx_reg[ptok];
          if (ir == -2) ir = tb->emit_const(64, 0);
          tb->emit_void(TV_TOP_STORE, 0, ir, vr, 0, vw);
          continue;
        }
        return false;
      }
      if (!parse_llvm_assign_inst(il, tks, mem_len, tb, ssa_reg, ovf_pair, slice_agg_param, ptr_idx_reg, alloca_reg, alloca_w, resolve_val)) {
        return false;
      }
    }
  }

  for (const BrPatch &bp : patches) {
    tb->insts[(size_t)bp.pc].b = bb_start_pc[bp.b_true];
  }
  return !tb->insts.empty();
}

static bool parse_arm64_reg(const std::string &tok, int *idx_out, uint32_t *w_out) {
  std::string t = clean_tok(tok);
  if (t == "wzr") { *idx_out = 31; *w_out = 32; return true; }
  if (t == "xzr") { *idx_out = 31; *w_out = 64; return true; }
  if (t.size() >= 2 && (t[0] == 'w' || t[0] == 'x') && isdigit((unsigned char)t[1])) {
    int n = atoi(t.c_str() + 1);
    if (n >= 0 && n <= 30) {
      *idx_out = n;
      *w_out = (t[0] == 'w') ? 32 : 64;
      return true;
    }
  }
  return false;
}

static std::vector<std::string> split_asm_ops(const std::string &s) {
  std::vector<std::string> out;
  int brk = 0;
  std::string cur;
  for (char ch : s) {
    if (ch == '[' || ch == '(') brk++;
    else if (ch == ']' || ch == ')') brk--;
    if (ch == ',' && brk == 0) { out.push_back(trim_ws(cur)); cur.clear(); }
    else cur.push_back(ch);
  }
  if (!trim_ws(cur).empty()) out.push_back(trim_ws(cur));
  return out;
}

struct ArmAsmPatch { int pc; std::string label; };

template <typename ReadGpr, typename WriteGpr, typename ParseOpnd, typename SetFlag, typename CondReg>
static bool parse_arm64_alu_or_br(
    const std::string &mn, const std::vector<std::string> &ops, TargetIrBuild *tb,
    int *gpr, bool *is_slice_base, std::map<int64_t, int> &stack_slots,
    ReadGpr &read_gpr, WriteGpr &write_gpr, ParseOpnd &parse_opnd,
    SetFlag &set_flag, CondReg &cond_reg,
    int fl_eq, int fl_lt_s, int fl_le_s, int fl_lt_u, int fl_le_u, int fl_vs, int fl_mi,
    std::vector<ArmAsmPatch> &patches) {
  (void)gpr;
  if (mn.rfind("b.", 0) == 0 && ops.size() == 1) {
    int cr = cond_reg(mn.substr(2));
    if (cr < 0) return false;
    int pc = tb->emit_void(TV_TOP_BR_COND, cr, 0, 0);
    tb->insts[(size_t)pc].c = pc + 1;
    patches.push_back({pc, ops[0]});
    return true;
  }
  if ((mn == "cbz" || mn == "cbnz") && ops.size() == 2) {
    int ri = -1; uint32_t rw = 0;
    if (!parse_arm64_reg(ops[0], &ri, &rw)) return false;
    int rv = read_gpr(ri, rw);
    int z = tb->emit_const(rw, 0);
    int cr = tb->emit_op(TV_TOP_ICMP, 1, rv, z, -1, 0, mn == "cbz" ? 0 : 1);
    int pc = tb->emit_void(TV_TOP_BR_COND, cr, 0, 0);
    tb->insts[(size_t)pc].c = pc + 1;
    patches.push_back({pc, ops[1]});
    return true;
  }
  if ((mn == "tbz" || mn == "tbnz") && ops.size() == 3) {
    int ri = -1; uint32_t rw = 0;
    if (!parse_arm64_reg(ops[0], &ri, &rw)) return false;
    std::string bs = ops[1][0] == '#' ? ops[1].substr(1) : ops[1];
    int bit = atoi(bs.c_str());
    uint32_t w = bit >= 32 ? 64 : 32;
    int rv = read_gpr(ri, w);
    int m = tb->emit_const(w, UINT64_C(1) << bit);
    int masked = tb->emit_op(TV_TOP_AND, w, rv, m);
    int cr = tb->emit_op(TV_TOP_ICMP, 1, masked, tb->emit_const(w, 0), -1, 0, mn == "tbz" ? 0 : 1);
    int pc = tb->emit_void(TV_TOP_BR_COND, cr, 0, 0);
    tb->insts[(size_t)pc].c = pc + 1;
    patches.push_back({pc, ops[2]});
    return true;
  }

  auto apply_arm64_mod = [&](int val, uint32_t w, const std::string &mod_s) -> int {
    auto mt = split_ws(mod_s);
    if (mt.empty()) return val;
    std::string kind = mt[0];
    uint64_t amt = 0;
    if (mt.size() >= 2) {
      std::string ns = mt[1][0] == '#' ? mt[1].substr(1) : mt[1];
      parse_int_const(ns, w, &amt);
    }
    if (kind == "lsl") return amt ? tb->emit_op(TV_TOP_SHL, w, val, tb->emit_const(w, amt), -1, TV_FLAG_MASK_W) : val;
    if (kind == "lsr") return amt ? tb->emit_op(TV_TOP_LSHR, w, val, tb->emit_const(w, amt), -1, TV_FLAG_MASK_W) : val;
    if (kind == "asr") return amt ? tb->emit_op(TV_TOP_ASHR, w, val, tb->emit_const(w, amt), -1, TV_FLAG_MASK_W) : val;
    if (kind == "ror") {
      if (!amt) return val;
      int lo = tb->emit_op(TV_TOP_LSHR, w, val, tb->emit_const(w, amt), -1, TV_FLAG_MASK_W);
      int hi = tb->emit_op(TV_TOP_SHL, w, val, tb->emit_const(w, w - amt), -1, TV_FLAG_MASK_W);
      return tb->emit_op(TV_TOP_OR, w, lo, hi);
    }
    if (kind == "uxtb") { int x = tb->ensure_width(val, 8, false); x = tb->ensure_width(x, w, false); return amt ? tb->emit_op(TV_TOP_SHL, w, x, tb->emit_const(w, amt), -1, TV_FLAG_MASK_W) : x; }
    if (kind == "uxth") { int x = tb->ensure_width(val, 16, false); x = tb->ensure_width(x, w, false); return amt ? tb->emit_op(TV_TOP_SHL, w, x, tb->emit_const(w, amt), -1, TV_FLAG_MASK_W) : x; }
    if (kind == "uxtw") { int x = tb->ensure_width(val, 32, false); x = tb->ensure_width(x, w, false); return amt ? tb->emit_op(TV_TOP_SHL, w, x, tb->emit_const(w, amt), -1, TV_FLAG_MASK_W) : x; }
    if (kind == "sxtb") { int x = tb->ensure_width(val, 8, false); x = tb->ensure_width(x, w, true); return amt ? tb->emit_op(TV_TOP_SHL, w, x, tb->emit_const(w, amt), -1, TV_FLAG_MASK_W) : x; }
    if (kind == "sxth") { int x = tb->ensure_width(val, 16, false); x = tb->ensure_width(x, w, true); return amt ? tb->emit_op(TV_TOP_SHL, w, x, tb->emit_const(w, amt), -1, TV_FLAG_MASK_W) : x; }
    if (kind == "sxtw") { int x = tb->ensure_width(val, 32, false); x = tb->ensure_width(x, w, true); return amt ? tb->emit_op(TV_TOP_SHL, w, x, tb->emit_const(w, amt), -1, TV_FLAG_MASK_W) : x; }
    return -1;
  };

  if ((mn == "cmp" || mn == "cmn" || mn == "tst") && ops.size() >= 2) {
    int ai = -1; uint32_t w = 0;
    if (!parse_arm64_reg(ops[0], &ai, &w)) return false;
    int ra = read_gpr(ai, w);
    int rb = parse_opnd(ops[1], w);
    if (rb < 0) return false;
    if (ops.size() >= 3) rb = apply_arm64_mod(rb, w, ops[2]);
    if (rb < 0) return false;
    if (mn == "tst") {
      int r = tb->emit_op(TV_TOP_AND, w, ra, rb);
      set_flag(fl_eq, tb->emit_op(TV_TOP_ICMP, 1, r, tb->emit_const(w, 0), -1, 0, 0));
      set_flag(fl_mi, tb->emit_op(TV_TOP_ICMP, 1, r, tb->emit_const(w, 0), -1, 0, 4));
      return true;
    }
    if (mn == "cmn") {
      int r = tb->emit_op(TV_TOP_ADD, w, ra, rb);
      set_flag(fl_eq, tb->emit_op(TV_TOP_ICMP, 1, r, tb->emit_const(w, 0), -1, 0, 0));
      set_flag(fl_vs, tb->emit_op(TV_TOP_OVF_S, 1, ra, rb, -1, 0, 0));
      set_flag(fl_mi, tb->emit_op(TV_TOP_ICMP, 1, r, tb->emit_const(w, 0), -1, 0, 4));
      return true;
    }
    set_flag(fl_eq, tb->emit_op(TV_TOP_ICMP, 1, ra, rb, -1, 0, 0));
    set_flag(fl_lt_u, tb->emit_op(TV_TOP_ICMP, 1, ra, rb, -1, 0, 2));
    set_flag(fl_le_u, tb->emit_op(TV_TOP_ICMP, 1, ra, rb, -1, 0, 3));
    set_flag(fl_lt_s, tb->emit_op(TV_TOP_ICMP, 1, ra, rb, -1, 0, 4));
    set_flag(fl_le_s, tb->emit_op(TV_TOP_ICMP, 1, ra, rb, -1, 0, 5));
    set_flag(fl_vs, tb->emit_op(TV_TOP_OVF_S, 1, ra, rb, -1, 0, 1));
    int diff = tb->emit_op(TV_TOP_SUB, w, ra, rb);
    set_flag(fl_mi, tb->emit_op(TV_TOP_ICMP, 1, diff, tb->emit_const(w, 0), -1, 0, 4));
    return true;
  }

  // Loads and stores on slice base pointer [xN] or [xN, xM, lsl #k] or [xN, #imm]:
  if ((mn.rfind("ldr", 0) == 0 || mn.rfind("ldur", 0) == 0 || mn.rfind("str", 0) == 0 || mn.rfind("stur", 0) == 0) && ops.size() >= 2) {
    bool is_ld = mn[0] == 'l';
    bool is_sb = mn.find("sb") != std::string::npos, is_sh = mn.find("sh") != std::string::npos, is_sw = mn.find("sw") != std::string::npos;
    bool is_b = is_sb || (!mn.empty() && mn.back() == 'b');
    bool is_h = is_sh || (!mn.empty() && mn.back() == 'h');
    int vi = -1; uint32_t vw = 0;
    if (!parse_arm64_reg(ops[0], &vi, &vw)) return false;
    uint32_t mem_w = is_b ? 8 : is_h ? 16 : is_sw ? 32 : vw;
    std::string addr = ops[1];
    if (addr.front() != '[' || addr.back() != ']') return false;
    auto aops = split_asm_ops(addr.substr(1, addr.size() - 2));
    if (!aops.empty() && (aops[0] == "sp" || aops[0] == "x29") && aops.size() <= 2) {
      int64_t soff = 0;
      if (aops.size() == 2) {
        std::string os = aops[1][0] == '#' ? aops[1].substr(1) : aops[1];
        char *ep = nullptr;
        soff = strtoll(os.c_str(), &ep, 0);
        if (!ep || *ep != '\0') return false;
      }
      int64_t skey = (aops[0] == "x29" ? INT64_C(1000000) : INT64_C(0)) + soff;
      if (!stack_slots.count(skey)) stack_slots[skey] = tb->emit_const(64, 0);
      int sreg = stack_slots[skey];
      if (is_ld) {
        int lv = tb->ensure_width(sreg, mem_w, false);
        write_gpr(vi, tb->ensure_width(lv, vw, is_sb || is_sh || is_sw), vw);
      } else {
        int sv64 = tb->ensure_width(tb->ensure_width(read_gpr(vi, vw), mem_w, false), 64, false);
        coax_t_TV_TargetInst mv{};
        mv.op = TV_TOP_MOV; mv.width = 64; mv.dst = sreg; mv.a = sv64; mv.b = mv.c = -1;
        tb->insts.push_back(mv);
      }
      return true;
    }
    int bi = -1; uint32_t bw = 0;
    if (aops.empty() || !parse_arm64_reg(aops[0], &bi, &bw) || !is_slice_base[bi]) return false;
    int elem_idx = tb->emit_const(64, 0);
    if (aops.size() >= 2) {
      int off = parse_opnd(aops[1], 64);
      if (off < 0) return false;
      if (aops.size() >= 3) off = apply_arm64_mod(off, 64, aops[2]);
      uint32_t byte_scale = mem_w / 8;
      elem_idx = byte_scale > 1 ? tb->emit_op(TV_TOP_LSHR, 64, off, tb->emit_const(64, byte_scale == 2 ? 1 : byte_scale == 4 ? 2 : 3), -1, TV_FLAG_MASK_W) : off;
    }
    if (is_ld) {
      int lv = tb->emit_op(TV_TOP_LOAD, mem_w, 0, elem_idx);
      write_gpr(vi, tb->ensure_width(lv, vw, is_sb || is_sh || is_sw), vw);
    } else {
      int sv = tb->ensure_width(read_gpr(vi, vw), mem_w, false);
      tb->emit_void(TV_TOP_STORE, 0, elem_idx, sv, 0, mem_w);
    }
    return true;
  }

  if (ops.empty()) return false;
  int di = -1; uint32_t dw = 0;
  if (!parse_arm64_reg(ops[0], &di, &dw)) return false;

  if (mn == "mov" && ops.size() == 2) {
    int sri = -1; uint32_t srw = 0;
    if (parse_arm64_reg(ops[1], &sri, &srw) && is_slice_base[sri] && dw == 64) {
      is_slice_base[di] = true;
      return true;
    }
    int v = parse_opnd(ops[1], dw);
    if (v < 0) return false;
    write_gpr(di, v, dw);
    return true;
  }
  if ((mn == "movz" || mn == "movn" || mn == "movk") && ops.size() >= 2) {
    uint64_t imm = 0, sh = 0;
    std::string is = ops[1][0] == '#' ? ops[1].substr(1) : ops[1];
    if (!parse_int_const(is, 64, &imm)) return false;
    if (ops.size() >= 3 && ops[2].rfind("lsl", 0) == 0) {
      auto st = split_ws(ops[2]);
      if (st.size() >= 2) parse_int_const(st[1][0] == '#' ? st[1].substr(1) : st[1], 64, &sh);
    }
    uint64_t shifted = (imm & 0xffffu) << sh;
    if (mn == "movz") write_gpr(di, tb->emit_const(dw, shifted), dw);
    else if (mn == "movn") write_gpr(di, tb->emit_const(dw, ~shifted), dw);
    else {
      int cur = read_gpr(di, dw);
      int cleared = tb->emit_op(TV_TOP_AND, dw, cur, tb->emit_const(dw, ~(UINT64_C(0xffff) << sh)));
      write_gpr(di, tb->emit_op(TV_TOP_OR, dw, cleared, tb->emit_const(dw, shifted)), dw);
    }
    return true;
  }
  if ((mn == "sxtb" || mn == "sxth" || mn == "sxtw" || mn == "uxtb" || mn == "uxth") && ops.size() == 2) {
    int si = -1; uint32_t sw = 0;
    if (!parse_arm64_reg(ops[1], &si, &sw)) return false;
    uint32_t cw = (mn.back() == 'b') ? 8 : (mn.back() == 'h') ? 16 : 32;
    int low = tb->ensure_width(read_gpr(si, 64), cw, false);
    write_gpr(di, tb->ensure_width(low, dw, mn[0] == 's'), dw);
    return true;
  }
  if ((mn == "sbfx" || mn == "ubfx") && ops.size() == 4) {
    int si = -1; uint32_t sw = 0;
    if (!parse_arm64_reg(ops[1], &si, &sw)) return false;
    uint64_t lsb = 0, width = 0;
    parse_int_const(ops[2][0] == '#' ? ops[2].substr(1) : ops[2], 64, &lsb);
    parse_int_const(ops[3][0] == '#' ? ops[3].substr(1) : ops[3], 64, &width);
    int rv = read_gpr(si, dw);
    if (lsb > 0) rv = tb->emit_op(TV_TOP_LSHR, dw, rv, tb->emit_const(dw, lsb), -1, TV_FLAG_MASK_W);
    if (width == 8 || width == 16 || width == 32) {
      int tr = tb->ensure_width(rv, (uint32_t)width, false);
      write_gpr(di, tb->ensure_width(tr, dw, mn[0] == 's'), dw);
      return true;
    }
    uint64_t m = (UINT64_C(1) << width) - 1;
    int masked = tb->emit_op(TV_TOP_AND, dw, rv, tb->emit_const(dw, m));
    if (mn == "ubfx") { write_gpr(di, masked, dw); return true; }
    int shl = tb->emit_op(TV_TOP_SHL, dw, masked, tb->emit_const(dw, dw - width), -1, TV_FLAG_MASK_W);
    write_gpr(di, tb->emit_op(TV_TOP_ASHR, dw, shl, tb->emit_const(dw, dw - width), -1, TV_FLAG_MASK_W), dw);
    return true;
  }
  if (mn == "cset" && ops.size() == 2) {
    int cr = cond_reg(ops[1]);
    if (cr < 0) return false;
    write_gpr(di, tb->ensure_width(cr, dw, false), dw);
    return true;
  }
  if ((mn == "csel" || mn == "csinc" || mn == "csinv" || mn == "csneg") && ops.size() == 4) {
    int rt = parse_opnd(ops[1], dw), rf = parse_opnd(ops[2], dw), cr = cond_reg(ops[3]);
    if (rt < 0 || rf < 0 || cr < 0) return false;
    if (mn == "csinc") rf = tb->emit_op(TV_TOP_ADD, dw, rf, tb->emit_const(dw, 1));
    else if (mn == "csinv") rf = tb->emit_op(TV_TOP_NOT, dw, rf);
    else if (mn == "csneg") rf = tb->emit_op(TV_TOP_NEG, dw, rf);
    write_gpr(di, tb->emit_op(TV_TOP_SELECT, dw, cr, rt, rf), dw);
    return true;
  }
  if ((mn == "madd" || mn == "msub") && ops.size() == 4) {
    int r1 = parse_opnd(ops[1], dw), r2 = parse_opnd(ops[2], dw), r3 = parse_opnd(ops[3], dw);
    if (r1 < 0 || r2 < 0 || r3 < 0) return false;
    int prod = tb->emit_op(TV_TOP_MUL, dw, r1, r2);
    write_gpr(di, tb->emit_op(mn == "madd" ? TV_TOP_ADD : TV_TOP_SUB, dw, r3, prod), dw);
    return true;
  }
  if ((mn == "smull" || mn == "umull") && ops.size() == 3 && dw == 64) {
    int r1 = parse_opnd(ops[1], 32), r2 = parse_opnd(ops[2], 32);
    if (r1 < 0 || r2 < 0) return false;
    bool sgn = mn[0] == 's';
    write_gpr(di, tb->emit_op(TV_TOP_MUL, 64, tb->ensure_width(r1, 64, sgn), tb->ensure_width(r2, 64, sgn)), 64);
    return true;
  }
  if ((mn == "extr" || mn == "ror") && ops.size() >= 3) {
    if (mn == "extr" && ops.size() == 4) {
      int r1 = parse_opnd(ops[1], dw), r2 = parse_opnd(ops[2], dw);
      uint64_t lsb = 0;
      parse_int_const(ops[3][0] == '#' ? ops[3].substr(1) : ops[3], dw, &lsb);
      if (r1 < 0 || r2 < 0) return false;
      if (lsb == 0) { write_gpr(di, r2, dw); return true; }
      int lo = tb->emit_op(TV_TOP_LSHR, dw, r2, tb->emit_const(dw, lsb), -1, TV_FLAG_MASK_W);
      int hi = tb->emit_op(TV_TOP_SHL, dw, r1, tb->emit_const(dw, dw - lsb), -1, TV_FLAG_MASK_W);
      write_gpr(di, tb->emit_op(TV_TOP_OR, dw, lo, hi), dw);
      return true;
    }
    int r1 = parse_opnd(ops[1], dw), r2 = parse_opnd(ops[2], dw);
    if (r1 < 0 || r2 < 0) return false;
    int sh = tb->emit_op(TV_TOP_AND, dw, r2, tb->emit_const(dw, dw - 1));
    int is_z = tb->emit_op(TV_TOP_ICMP, 1, sh, tb->emit_const(dw, 0), -1, 0, 0);
    int csh = tb->emit_op(TV_TOP_AND, dw, tb->emit_op(TV_TOP_SUB, dw, tb->emit_const(dw, dw), sh), tb->emit_const(dw, dw - 1));
    int lo = tb->emit_op(TV_TOP_LSHR, dw, r1, sh, -1, TV_FLAG_MASK_W);
    int hi = tb->emit_op(TV_TOP_SHL, dw, r1, csh, -1, TV_FLAG_MASK_W);
    write_gpr(di, tb->emit_op(TV_TOP_SELECT, dw, is_z, r1, tb->emit_op(TV_TOP_OR, dw, lo, hi)), dw);
    return true;
  }
  if ((mn == "neg" || mn == "negs" || mn == "mvn") && ops.size() >= 2) {
    int r1 = parse_opnd(ops[1], dw);
    if (r1 < 0) return false;
    if (ops.size() >= 3) r1 = apply_arm64_mod(r1, dw, ops[2]);
    int res = tb->emit_op(mn == "mvn" ? TV_TOP_NOT : TV_TOP_NEG, dw, r1);
    if (mn == "negs") {
      set_flag(fl_eq, tb->emit_op(TV_TOP_ICMP, 1, res, tb->emit_const(dw, 0), -1, 0, 0));
      set_flag(fl_vs, tb->emit_op(TV_TOP_OVF_S, 1, r1, -1, -1, 0, 3));
      set_flag(fl_mi, tb->emit_op(TV_TOP_ICMP, 1, res, tb->emit_const(dw, 0), -1, 0, 4));
    }
    write_gpr(di, res, dw);
    return true;
  }
  if (ops.size() >= 3) {
    int r1 = parse_opnd(ops[1], dw), r2 = parse_opnd(ops[2], dw);
    if (r1 < 0 || r2 < 0) return false;
    if (ops.size() >= 4) r2 = apply_arm64_mod(r2, dw, ops[3]);
    if (r2 < 0) return false;
    if (mn == "bic") r2 = tb->emit_op(TV_TOP_NOT, dw, r2);
    if (mn == "orn" || mn == "eon") r2 = tb->emit_op(TV_TOP_NOT, dw, r2);
    uint32_t bop = (mn == "add" || mn == "adds") ? TV_TOP_ADD
                 : (mn == "sub" || mn == "subs") ? TV_TOP_SUB
                 : mn == "mul" ? TV_TOP_MUL
                 : mn == "udiv" ? TV_TOP_UDIV : mn == "sdiv" ? TV_TOP_SDIV
                 : (mn == "lsl" || mn == "lslv") ? TV_TOP_SHL
                 : (mn == "lsr" || mn == "lsrv") ? TV_TOP_LSHR
                 : (mn == "asr" || mn == "asrv") ? TV_TOP_ASHR
                 : (mn == "and" || mn == "ands" || mn == "bic") ? TV_TOP_AND
                 : (mn == "orr" || mn == "orn") ? TV_TOP_OR
                 : (mn == "eor" || mn == "eon") ? TV_TOP_XOR : 0;
    if (!bop) return false;
    uint32_t fl = (bop == TV_TOP_UDIV || bop == TV_TOP_SDIV) ? TV_FLAG_TOTAL_DIV
                : (bop >= TV_TOP_SHL && bop <= TV_TOP_ASHR) ? TV_FLAG_MASK_W : 0;
    int res = tb->emit_op(bop, dw, r1, r2, -1, fl);
    if (mn == "adds" || mn == "subs" || mn == "ands") {
      set_flag(fl_eq, tb->emit_op(TV_TOP_ICMP, 1, res, tb->emit_const(dw, 0), -1, 0, 0));
      set_flag(fl_mi, tb->emit_op(TV_TOP_ICMP, 1, res, tb->emit_const(dw, 0), -1, 0, 4));
      if (mn == "adds" || mn == "subs") {
        uint64_t oimm = mn == "adds" ? 0 : 1;
        set_flag(fl_vs, tb->emit_op(TV_TOP_OVF_S, 1, r1, r2, -1, 0, oimm));
        if (mn == "subs") {
          set_flag(fl_lt_u, tb->emit_op(TV_TOP_ICMP, 1, r1, r2, -1, 0, 2));
          set_flag(fl_le_u, tb->emit_op(TV_TOP_ICMP, 1, r1, r2, -1, 0, 3));
          set_flag(fl_lt_s, tb->emit_op(TV_TOP_ICMP, 1, r1, r2, -1, 0, 4));
          set_flag(fl_le_s, tb->emit_op(TV_TOP_ICMP, 1, r1, r2, -1, 0, 5));
        } else {
          // ARM64 `adds` sets C=1 on unsigned carry (overflow), so `b.hs`/`b.cs` tests unsigned overflow and `b.lo` tests !ovf_u!
          int ovu = tb->emit_op(TV_TOP_OVF_U, 1, r1, r2, -1, 0, 0);
          set_flag(fl_lt_u, tb->emit_op(TV_TOP_NOT, 1, ovu));
        }
      }
    }
    write_gpr(di, res, dw);
    return true;
  }
  return false;
}

static bool parse_arm64_func(const std::string &asm_text, const std::string &fn_sym,
                             const ProcDecl *proc, int mem_len, TargetIrBuild *tb) {
  auto trap_map = collect_trap_strings(asm_text);
  std::istringstream in(asm_text);
  std::string line;
  std::vector<std::string> body;
  bool in_fn = false;
  std::string sym1 = fn_sym + ":", sym2 = "_" + fn_sym + ":";
  while (std::getline(in, line)) {
    std::string t = trim_ws(line);
    if (!in_fn) {
      if (t.rfind(sym1, 0) == 0 || t.rfind(sym2, 0) == 0) in_fn = true;
    } else {
      if (t.rfind(".cfi_endproc", 0) == 0 || t.find("-- End function") != std::string::npos) break;
      size_t sc = t.find(';');
      if (sc != std::string::npos) t = trim_ws(t.substr(0, sc));
      size_t hc = t.find("//");
      if (hc != std::string::npos) t = trim_ws(t.substr(0, hc));
      if (t.empty() || t[0] == '.') continue;
      body.push_back(t);
    }
  }
  if (!in_fn || body.empty()) return false;

  std::vector<uint32_t> pwidths;
  uint32_t mem_ew = 0;
  for (const Param &prm : proc->params) {
    coax_t_CTIR_TypeTag ptag = COAX_CTIR_TypeTag_VOID;
    if (!type_to_ctir(prm.type, &ptag)) return false;
    if (ptag == COAX_CTIR_TypeTag_SLICE) {
      pwidths.push_back(64);
      coax_t_CTIR_TypeTag et = COAX_CTIR_TypeTag_VOID;
      if (slice_elem_ctir(prm.type, &et, nullptr)) mem_ew = CTIR_type_bits(et);
    } else {
      pwidths.push_back(CTIR_type_bits(ptag));
    }
  }
  coax_t_CTIR_TypeTag rtag = COAX_CTIR_TypeTag_VOID;
  if (!type_to_ctir(proc->ret, &rtag)) return false;
  uint32_t ret_w = rtag == COAX_CTIR_TypeTag_VOID ? 0 : CTIR_type_bits(rtag);
  tb->target = TV_TARGET_ARM64;
  tb->init_params(pwidths, ret_w, mem_ew, mem_ew ? mem_len : 0);

  // Allocate 31 mutable 64-bit architectural GPRs x0..x30 + condition flags:
  int gpr[32];
  bool is_slice_base[32] = {};
  for (int i = 0; i < 31; ++i) gpr[i] = tb->emit_const(64, 0);
  gpr[31] = -1;

  int hw_arg = 0;
  for (int32_t pi = 0; pi < proc->params.count; ++pi) {
    coax_t_CTIR_TypeTag ptag = COAX_CTIR_TypeTag_VOID;
    type_to_ctir(proc->params[pi].type, &ptag);
    if (ptag == COAX_CTIR_TypeTag_SLICE) {
      if (hw_arg + 1 >= 8) return false;
      is_slice_base[hw_arg] = true;
      int len64 = tb->emit_const(64, (uint64_t)mem_len);
      coax_t_TV_TargetInst mv{};
      mv.op = TV_TOP_MOV; mv.width = 64; mv.dst = gpr[hw_arg + 1]; mv.a = len64; mv.b = mv.c = -1;
      tb->insts.push_back(mv);
      hw_arg += 2;
    } else {
      if (hw_arg >= 8) return false;
      bool sgn = CTIR_type_is_signed(ptag);
      int ext = tb->ensure_width(pi, 64, sgn);
      coax_t_TV_TargetInst mv{};
      mv.op = TV_TOP_MOV; mv.width = 64; mv.dst = gpr[hw_arg]; mv.a = ext; mv.b = mv.c = -1;
      tb->insts.push_back(mv);
      hw_arg += 1;
    }
  }

  auto read_gpr = [&](int idx, uint32_t w) -> int {
    if (idx == 31) return tb->emit_const(w, 0);
    return tb->ensure_width(gpr[idx], w, false);
  };
  auto write_gpr = [&](int idx, int val_r, uint32_t w) {
    if (idx == 31) return;
    is_slice_base[idx] = false;
    int v64 = (w == 64) ? val_r : tb->ensure_width(val_r, 64, false);
    coax_t_TV_TargetInst mv{};
    mv.op = TV_TOP_MOV; mv.width = 64; mv.dst = gpr[idx]; mv.a = v64; mv.b = mv.c = -1;
    tb->insts.push_back(mv);
  };
  auto parse_opnd = [&](const std::string &op_s, uint32_t w) -> int {
    int ri = -1; uint32_t rw = 0;
    if (parse_arm64_reg(op_s, &ri, &rw)) return read_gpr(ri, w);
    std::string s = op_s;
    if (!s.empty() && s[0] == '#') s = s.substr(1);
    uint64_t cv = 0;
    if (parse_int_const(s, w, &cv)) return tb->emit_const(w, cv);
    return -1;
  };

  int fl_eq = tb->emit_const(1, 0), fl_lt_s = tb->emit_const(1, 0), fl_le_s = tb->emit_const(1, 0);
  int fl_lt_u = tb->emit_const(1, 0), fl_le_u = tb->emit_const(1, 0), fl_vs = tb->emit_const(1, 0), fl_mi = tb->emit_const(1, 0);
  auto set_flag = [&](int dst_fl, int val) {
    coax_t_TV_TargetInst mv{};
    mv.op = TV_TOP_MOV; mv.width = 1; mv.dst = dst_fl; mv.a = val; mv.b = mv.c = -1;
    tb->insts.push_back(mv);
  };
  auto cond_reg = [&](const std::string &cc) -> int {
    if (cc == "eq") return fl_eq;
    if (cc == "ne") return tb->emit_op(TV_TOP_NOT, 1, fl_eq);
    if (cc == "lt") return fl_lt_s;
    if (cc == "ge") return tb->emit_op(TV_TOP_NOT, 1, fl_lt_s);
    if (cc == "le") return fl_le_s;
    if (cc == "gt") return tb->emit_op(TV_TOP_NOT, 1, fl_le_s);
    if (cc == "lo" || cc == "cc") return fl_lt_u;
    if (cc == "hs" || cc == "cs") return tb->emit_op(TV_TOP_NOT, 1, fl_lt_u);
    if (cc == "ls") return fl_le_u;
    if (cc == "hi") return tb->emit_op(TV_TOP_NOT, 1, fl_le_u);
    if (cc == "vs") return fl_vs;
    if (cc == "vc") return tb->emit_op(TV_TOP_NOT, 1, fl_vs);
    if (cc == "mi") return fl_mi;
    if (cc == "pl") return tb->emit_op(TV_TOP_NOT, 1, fl_mi);
    return -1;
  };

  std::map<std::string, int> label_pc;
  std::map<int64_t, int> stack_slots;
  std::vector<ArmAsmPatch> patches;
  std::string last_sym_ref;

  for (const std::string &l : body) {
    if (l.back() == ':' && l.find(' ') == std::string::npos && l.find('\t') == std::string::npos) {
      label_pc[l.substr(0, l.size() - 1)] = (int)tb->insts.size();
      continue;
    }
    size_t sp = l.find_first_of(" \t");
    std::string mn = sp == std::string::npos ? l : l.substr(0, sp);
    std::vector<std::string> ops = sp == std::string::npos ? std::vector<std::string>{} : split_asm_ops(l.substr(sp + 1));

    if (mn == "stp" || mn == "ldp" || mn == "nop" || mn == "pacibsp" || mn == "autibsp" || mn == "bti") continue;
    if ((mn == "sub" || mn == "add") && !ops.empty() && ops[0] == "sp") continue;
    if (mn == "mov" && ops.size() == 2 && (ops[0] == "x29" || ops[1] == "sp")) continue;
    if (mn == "adrp" || (mn == "add" && ops.size() == 3 && ops[2].find("@PAGEOFF") != std::string::npos)) {
      for (const auto &kv : trap_map) {
        if (l.find(kv.first) != std::string::npos) last_sym_ref = kv.first;
      }
      continue;
    }
    if (mn == "bl" || mn == "b") {
      if (!ops.empty() && ops[0].find("coax_trap") != std::string::npos) {
        uint64_t tk = (!last_sym_ref.empty() && trap_map.count(last_sym_ref)) ? trap_map[last_sym_ref] : (uint64_t)COAX_CTIR_TrapKind_ASSERT_FAILED;
        tb->emit_void(TV_TOP_TRAP_IF, tb->emit_const(1, 1), -1, -1, tk);
        tb->emit_void(TV_TOP_RET, ret_w == 0 ? -1 : tb->emit_const(ret_w, 0));
        continue;
      }
      if (mn == "b" && ops.size() == 1) {
        int pc = tb->emit_void(TV_TOP_BR, -1, 0);
        patches.push_back({pc, ops[0]});
        continue;
      }
    }
    if (mn == "ret") {
      int rv = ret_w == 0 ? -1 : tb->ensure_width(read_gpr(0, ret_w <= 32 ? 32 : 64), ret_w, false);
      tb->emit_void(TV_TOP_RET, rv);
      continue;
    }
    if (!parse_arm64_alu_or_br(mn, ops, tb, gpr, is_slice_base, stack_slots, read_gpr, write_gpr, parse_opnd, set_flag, cond_reg,
                               fl_eq, fl_lt_s, fl_le_s, fl_lt_u, fl_le_u, fl_vs, fl_mi, patches)) {
      return false;
    }
  }
  for (const ArmAsmPatch &ap : patches) {
    if (!label_pc.count(ap.label) || label_pc[ap.label] <= ap.pc) return false;
    tb->insts[(size_t)ap.pc].b = label_pc[ap.label];
  }
  return !tb->insts.empty();
}

static bool parse_x86_reg(const std::string &tok, int *idx_out, uint32_t *w_out) {
  std::string t = clean_tok(tok);
  if (t.empty() || t[0] != '%') return false;
  t = t.substr(1);
  struct Entry { const char *name; int idx; uint32_t w; };
  static const Entry tab[] = {
    {"rax",0,64},{"eax",0,32},{"ax",0,16},{"al",0,8},
    {"rcx",1,64},{"ecx",1,32},{"cx",1,16},{"cl",1,8},
    {"rdx",2,64},{"edx",2,32},{"dx",2,16},{"dl",2,8},
    {"rbx",3,64},{"ebx",3,32},{"bx",3,16},{"bl",3,8},
    {"rsp",4,64},{"esp",4,32},
    {"rbp",5,64},{"ebp",5,32},
    {"rsi",6,64},{"esi",6,32},{"si",6,16},{"sil",6,8},
    {"rdi",7,64},{"edi",7,32},{"di",7,16},{"dil",7,8},
    {"r8",8,64},{"r8d",8,32},{"r8w",8,16},{"r8b",8,8},
    {"r9",9,64},{"r9d",9,32},{"r9w",9,16},{"r9b",9,8},
    {"r10",10,64},{"r10d",10,32},{"r10w",10,16},{"r10b",10,8},
    {"r11",11,64},{"r11d",11,32},{"r11w",11,16},{"r11b",11,8},
    {"r12",12,64},{"r12d",12,32},{"r12w",12,16},{"r12b",12,8},
    {"r13",13,64},{"r13d",13,32},{"r13w",13,16},{"r13b",13,8},
    {"r14",14,64},{"r14d",14,32},{"r14w",14,16},{"r14b",14,8},
    {"r15",15,64},{"r15d",15,32},{"r15w",15,16},{"r15b",15,8},
  };
  for (const auto &e : tab) {
    if (t == e.name) { *idx_out = e.idx; *w_out = e.w; return true; }
  }
  return false;
}

static uint32_t x86_suffix_w(char c) {
  return c == 'b' ? 8 : c == 'w' ? 16 : c == 'l' ? 32 : c == 'q' ? 64 : 0;
}

template <typename ReadGpr, typename WriteGpr, typename ParseOpnd, typename ParseMem, typename ParseSlot, typename SetFlag>
static bool parse_x86_alu(
    const std::string &mn, const std::vector<std::string> &ops, TargetIrBuild *tb,
    bool *is_slice_base, ReadGpr &read_gpr, WriteGpr &write_gpr, ParseOpnd &parse_opnd,
    ParseMem &parse_x86_mem, ParseSlot &parse_stack_slot, SetFlag &set_flag,
    int fl_eq, int fl_lt_s, int fl_le_s, int fl_lt_u, int fl_le_u, int fl_of, int fl_sf) {
  uint32_t w = mn.empty() ? 0 : x86_suffix_w(mn.back());
  std::string base = w ? mn.substr(0, mn.size() - 1) : mn;
  if (mn == "movabsq") { base = "mov"; w = 64; }

  if (base == "mov" && ops.size() == 2) {
    int si = -1, di = -1; uint32_t sw = 0, dw = 0;
    if (parse_x86_reg(ops[0], &si, &sw) && parse_x86_reg(ops[1], &di, &dw) && is_slice_base[si] && dw == 64) {
      is_slice_base[di] = true;
      return true;
    }
    int slot_dst = -1;
    if (ops[1].find('(') != std::string::npos && parse_stack_slot(ops[1], &slot_dst)) {
      int sv = parse_opnd(ops[0], w);
      if (sv < 0) return false;
      int sv64 = tb->ensure_width(sv, 64, false);
      coax_t_TV_TargetInst mv{};
      mv.op = TV_TOP_MOV; mv.width = 64; mv.dst = slot_dst; mv.a = sv64; mv.b = mv.c = -1;
      tb->insts.push_back(mv);
      return true;
    }
    int bidx = -1, eidx = -1;
    if (ops[0].find('(') != std::string::npos && parse_x86_mem(ops[0], &bidx, &eidx, w)) {
      if (!parse_x86_reg(ops[1], &di, &dw)) return false;
      write_gpr(di, tb->emit_op(TV_TOP_LOAD, w, 0, eidx), w);
      return true;
    }
    if (ops[1].find('(') != std::string::npos && parse_x86_mem(ops[1], &bidx, &eidx, w)) {
      int sv = parse_opnd(ops[0], w);
      if (sv < 0) return false;
      tb->emit_void(TV_TOP_STORE, 0, eidx, sv, 0, w);
      return true;
    }
    if (!parse_x86_reg(ops[1], &di, &dw)) return false;
    int v = parse_opnd(ops[0], dw);
    if (v < 0) return false;
    write_gpr(di, v, dw);
    return true;
  }
  if ((base == "cmp" || base == "test") && ops.size() == 2 && w) {
    int rb = parse_opnd(ops[0], w), ra = parse_opnd(ops[1], w);
    if (ra < 0 || rb < 0) return false;
    if (base == "test") {
      int r = tb->emit_op(TV_TOP_AND, w, ra, rb);
      set_flag(fl_eq, tb->emit_op(TV_TOP_ICMP, 1, r, tb->emit_const(w, 0), -1, 0, 0));
      set_flag(fl_sf, tb->emit_op(TV_TOP_ICMP, 1, r, tb->emit_const(w, 0), -1, 0, 4));
      set_flag(fl_of, tb->emit_const(1, 0));
      set_flag(fl_lt_u, tb->emit_const(1, 0));
      set_flag(fl_lt_s, fl_sf);
      set_flag(fl_le_s, tb->emit_op(TV_TOP_OR, 1, fl_eq, fl_sf));
      return true;
    }
    set_flag(fl_eq, tb->emit_op(TV_TOP_ICMP, 1, ra, rb, -1, 0, 0));
    set_flag(fl_lt_u, tb->emit_op(TV_TOP_ICMP, 1, ra, rb, -1, 0, 2));
    set_flag(fl_le_u, tb->emit_op(TV_TOP_ICMP, 1, ra, rb, -1, 0, 3));
    set_flag(fl_lt_s, tb->emit_op(TV_TOP_ICMP, 1, ra, rb, -1, 0, 4));
    set_flag(fl_le_s, tb->emit_op(TV_TOP_ICMP, 1, ra, rb, -1, 0, 5));
    set_flag(fl_of, tb->emit_op(TV_TOP_OVF_S, 1, ra, rb, -1, 0, 1));
    int diff = tb->emit_op(TV_TOP_SUB, w, ra, rb);
    set_flag(fl_sf, tb->emit_op(TV_TOP_ICMP, 1, diff, tb->emit_const(w, 0), -1, 0, 4));
    return true;
  }
  if ((base == "idiv" || base == "div") && ops.size() == 1 && w) {
    int den = parse_opnd(ops[0], w);
    int num = read_gpr(0, w);
    if (den < 0) return false;
    bool sgn = base == "idiv";
    int q = tb->emit_op(sgn ? TV_TOP_SDIV : TV_TOP_UDIV, w, num, den, -1, sgn ? TV_FLAG_X86_IDIV : 0);
    int r = tb->emit_op(sgn ? TV_TOP_SREM : TV_TOP_UREM, w, num, den, -1, sgn ? TV_FLAG_X86_IDIV : 0);
    write_gpr(0, q, w);
    write_gpr(2, r, w);
    return true;
  }
  if ((base == "neg" || base == "not" || base == "inc" || base == "dec") && ops.size() == 1 && w) {
    int di = -1; uint32_t dw = 0;
    if (!parse_x86_reg(ops[0], &di, &dw)) return false;
    int ra = read_gpr(di, w);
    int res = base == "not" ? tb->emit_op(TV_TOP_NOT, w, ra)
            : base == "neg" ? tb->emit_op(TV_TOP_NEG, w, ra)
            : tb->emit_op(base == "inc" ? TV_TOP_ADD : TV_TOP_SUB, w, ra, tb->emit_const(w, 1));
    if (base != "not") {
      set_flag(fl_eq, tb->emit_op(TV_TOP_ICMP, 1, res, tb->emit_const(w, 0), -1, 0, 0));
      set_flag(fl_sf, tb->emit_op(TV_TOP_ICMP, 1, res, tb->emit_const(w, 0), -1, 0, 4));
      if (base == "neg") set_flag(fl_of, tb->emit_op(TV_TOP_OVF_S, 1, ra, -1, -1, 0, 3));
      else set_flag(fl_of, tb->emit_op(TV_TOP_OVF_S, 1, ra, tb->emit_const(w, 1), -1, 0, base == "inc" ? 0 : 1));
    }
    write_gpr(di, res, w);
    return true;
  }
  if ((base == "rol" || base == "ror") && ops.size() >= 1 && w) {
    int di = -1; uint32_t dw = 0;
    std::string dst_op = ops.back();
    if (!parse_x86_reg(dst_op, &di, &dw)) return false;
    int rx = read_gpr(di, w);
    int rc = (ops.size() == 1) ? tb->emit_const(w, 1) : parse_opnd(ops[0], w);
    if (rc < 0) return false;
    int sh = tb->emit_op(TV_TOP_AND, w, rc, tb->emit_const(w, w - 1));
    int is_z = tb->emit_op(TV_TOP_ICMP, 1, sh, tb->emit_const(w, 0), -1, 0, 0);
    int csh = tb->emit_op(TV_TOP_AND, w, tb->emit_op(TV_TOP_SUB, w, tb->emit_const(w, w), sh), tb->emit_const(w, w - 1));
    int p1 = base == "rol" ? tb->emit_op(TV_TOP_SHL, w, rx, sh, -1, TV_FLAG_MASK_W) : tb->emit_op(TV_TOP_LSHR, w, rx, sh, -1, TV_FLAG_MASK_W);
    int p2 = base == "rol" ? tb->emit_op(TV_TOP_LSHR, w, rx, csh, -1, TV_FLAG_MASK_W) : tb->emit_op(TV_TOP_SHL, w, rx, csh, -1, TV_FLAG_MASK_W);
    write_gpr(di, tb->emit_op(TV_TOP_SELECT, w, is_z, rx, tb->emit_op(TV_TOP_OR, w, p1, p2)), w);
    return true;
  }
  if (base == "imul" && ops.size() == 3 && w) {
    // imull $imm, %src, %dst
    int di = -1; uint32_t dw = 0;
    if (!parse_x86_reg(ops[2], &di, &dw)) return false;
    int r1 = parse_opnd(ops[1], w), r2 = parse_opnd(ops[0], w);
    if (r1 < 0 || r2 < 0) return false;
    int res = tb->emit_op(TV_TOP_MUL, w, r1, r2);
    set_flag(fl_of, tb->emit_op(TV_TOP_OVF_S, 1, r1, r2, -1, 0, 2));
    write_gpr(di, res, w);
    return true;
  }
  if (ops.size() >= 1 && w) {
    int di = -1; uint32_t dw = 0;
    if (!parse_x86_reg(ops.back(), &di, &dw)) return false;
    int ra = read_gpr(di, w);
    int rb = (ops.size() == 1) ? tb->emit_const(w, 1) : parse_opnd(ops[0], w);
    if (rb < 0) return false;
    uint32_t bop = base == "add" ? TV_TOP_ADD : base == "sub" ? TV_TOP_SUB : base == "imul" ? TV_TOP_MUL
                 : (base == "shl" || base == "sal") ? TV_TOP_SHL : base == "shr" ? TV_TOP_LSHR : base == "sar" ? TV_TOP_ASHR
                 : base == "and" ? TV_TOP_AND : base == "or" ? TV_TOP_OR : base == "xor" ? TV_TOP_XOR : 0;
    if (!bop) return false;
    uint32_t fl = (bop >= TV_TOP_SHL && bop <= TV_TOP_ASHR) ? TV_FLAG_MASK_X86 : 0;
    int res = tb->emit_op(bop, w, ra, rb, -1, fl);
    if (bop == TV_TOP_ADD || bop == TV_TOP_SUB || bop == TV_TOP_MUL || bop >= TV_TOP_SHL) {
      set_flag(fl_eq, tb->emit_op(TV_TOP_ICMP, 1, res, tb->emit_const(w, 0), -1, 0, 0));
      set_flag(fl_sf, tb->emit_op(TV_TOP_ICMP, 1, res, tb->emit_const(w, 0), -1, 0, 4));
      if (bop == TV_TOP_ADD || bop == TV_TOP_SUB || bop == TV_TOP_MUL) {
        uint64_t oimm = bop == TV_TOP_ADD ? 0 : bop == TV_TOP_SUB ? 1 : 2;
        set_flag(fl_of, tb->emit_op(TV_TOP_OVF_S, 1, ra, rb, -1, 0, oimm));
        set_flag(fl_lt_u, tb->emit_op(TV_TOP_OVF_U, 1, ra, rb, -1, 0, oimm));
      } else {
        set_flag(fl_of, tb->emit_const(1, 0));
        set_flag(fl_lt_u, tb->emit_const(1, 0));
      }
    }
    write_gpr(di, res, w);
    return true;
  }
  return false;
}

template <typename ReadGpr, typename WriteGpr, typename ParseOpnd, typename ParseSlot, typename SetFlag, typename CondReg>
static bool parse_x86_64_body(
    const std::vector<std::string> &body, uint32_t ret_w, const std::map<std::string, uint64_t> &trap_map,
    TargetIrBuild *tb, int *gpr, bool *is_slice_base, ReadGpr &read_gpr, WriteGpr &write_gpr,
    ParseOpnd &parse_opnd, ParseSlot &parse_stack_slot, SetFlag &set_flag, CondReg &cond_reg,
    int fl_eq, int fl_lt_s, int fl_le_s, int fl_lt_u, int fl_le_u, int fl_of, int fl_sf) {
  (void)gpr;
  std::map<std::string, int> label_pc;
  std::map<int64_t, int> stack_slots;
  std::vector<ArmAsmPatch> patches;
  std::string last_sym_ref;

  auto parse_x86_mem = [&](const std::string &op_s, int *base_idx_out, int *elem_idx_out, uint32_t mem_w) -> bool {
    // disp(%base,%idx,scale) or (%base) or disp(%base)
    size_t lp = op_s.find('('), rp = op_s.rfind(')');
    if (lp == std::string::npos || rp == std::string::npos || rp <= lp) return false;
    std::string disp_s = trim_ws(op_s.substr(0, lp));
    auto mops = split_asm_ops(op_s.substr(lp + 1, rp - lp - 1));
    int bi = -1; uint32_t bw = 0;
    if (mops.empty() || !parse_x86_reg(mops[0], &bi, &bw) || !is_slice_base[bi]) return false;
    *base_idx_out = bi;
    int off = tb->emit_const(64, 0);
    if (!disp_s.empty()) {
      uint64_t dv = 0;
      if (!parse_int_const(disp_s, 64, &dv)) return false;
      off = tb->emit_const(64, dv);
    }
    if (mops.size() >= 2 && !mops[1].empty()) {
      int ii = -1; uint32_t iw = 0;
      if (!parse_x86_reg(mops[1], &ii, &iw)) return false;
      int ireg = read_gpr(ii, 64);
      uint64_t scale = 1;
      if (mops.size() >= 3) parse_int_const(mops[2], 64, &scale);
      if (scale > 1) ireg = tb->emit_op(TV_TOP_MUL, 64, ireg, tb->emit_const(64, scale));
      off = tb->emit_op(TV_TOP_ADD, 64, off, ireg);
    }
    uint32_t bsz = mem_w / 8;
    *elem_idx_out = bsz > 1 ? tb->emit_op(TV_TOP_LSHR, 64, off, tb->emit_const(64, bsz == 2 ? 1 : bsz == 4 ? 2 : 3), -1, TV_FLAG_MASK_X86) : off;
    return true;
  };

  for (const std::string &l : body) {
    if (l.back() == ':' && l.find(' ') == std::string::npos && l.find('\t') == std::string::npos) {
      label_pc[l.substr(0, l.size() - 1)] = (int)tb->insts.size();
      continue;
    }
    size_t sp = l.find_first_of(" \t");
    std::string mn = sp == std::string::npos ? l : l.substr(0, sp);
    std::vector<std::string> ops = sp == std::string::npos ? std::vector<std::string>{} : split_asm_ops(l.substr(sp + 1));

    if (mn == "pushq" || mn == "popq" || mn == "nop" || mn == "nopl" || mn == "nopw" || mn == "endbr64") continue;
    if (mn == "movq" && ops.size() == 2 && (ops[1] == "%rbp" || ops[0] == "%rsp")) continue;
    if ((mn == "subq" || mn == "addq") && ops.size() == 2 && ops[1] == "%rsp") continue;

    if (mn == "leaq" && ops.size() == 2 && ops[0].find("(%rip)") != std::string::npos) {
      for (const auto &kv : trap_map) {
        if (ops[0].find(kv.first) != std::string::npos) last_sym_ref = kv.first;
      }
      continue;
    }
    if ((mn == "callq" || mn == "call" || mn == "jmp") && ops.size() == 1 && ops[0].find("coax_trap") != std::string::npos) {
      uint64_t tk = (!last_sym_ref.empty() && trap_map.count(last_sym_ref)) ? trap_map.at(last_sym_ref) : (uint64_t)COAX_CTIR_TrapKind_ASSERT_FAILED;
      tb->emit_void(TV_TOP_TRAP_IF, tb->emit_const(1, 1), -1, -1, tk);
      tb->emit_void(TV_TOP_RET, ret_w == 0 ? -1 : tb->emit_const(ret_w, 0));
      continue;
    }
    if (mn == "retq" || mn == "ret") {
      int rv = ret_w == 0 ? -1 : read_gpr(0, ret_w);
      tb->emit_void(TV_TOP_RET, rv);
      continue;
    }
    if (mn == "jmp" && ops.size() == 1) {
      int pc = tb->emit_void(TV_TOP_BR, -1, 0);
      patches.push_back({pc, ops[0]});
      continue;
    }
    if (mn.size() >= 2 && mn[0] == 'j' && ops.size() == 1) {
      int cr = cond_reg(mn.substr(1));
      if (cr < 0) return false;
      int pc = tb->emit_void(TV_TOP_BR_COND, cr, 0, 0);
      tb->insts[(size_t)pc].c = pc + 1;
      patches.push_back({pc, ops[0]});
      continue;
    }
    if (mn.rfind("set", 0) == 0 && ops.size() == 1) {
      int di = -1; uint32_t dw = 0;
      int cr = cond_reg(mn.substr(3));
      if (cr < 0 || !parse_x86_reg(ops[0], &di, &dw)) return false;
      write_gpr(di, tb->ensure_width(cr, dw, false), dw);
      continue;
    }
    if (mn == "cltq" || mn == "cdqe") { write_gpr(0, tb->ensure_width(read_gpr(0, 32), 64, true), 64); continue; }
    if (mn == "cwtl" || mn == "cwde") { write_gpr(0, tb->ensure_width(read_gpr(0, 16), 32, true), 32); continue; }
    if (mn == "cbtw" || mn == "cbw") { write_gpr(0, tb->ensure_width(read_gpr(0, 8), 16, true), 16); continue; }
    if (mn == "cltd" || mn == "cdq") {
      int s = tb->emit_op(TV_TOP_ASHR, 32, read_gpr(0, 32), tb->emit_const(32, 31), -1, TV_FLAG_MASK_X86);
      write_gpr(2, s, 32);
      continue;
    }
    if (mn == "cqto" || mn == "cqo") {
      int s = tb->emit_op(TV_TOP_ASHR, 64, read_gpr(0, 64), tb->emit_const(64, 63), -1, TV_FLAG_MASK_X86);
      write_gpr(2, s, 64);
      continue;
    }
    if (mn.rfind("cmov", 0) == 0 && ops.size() == 2) {
      std::string cc = mn.substr(4);
      uint32_t sw = x86_suffix_w(cc.back());
      if (sw) cc.pop_back();
      int di = -1; uint32_t dw = 0;
      if (!parse_x86_reg(ops[1], &di, &dw)) return false;
      int cr = cond_reg(cc), rs = parse_opnd(ops[0], dw), rd = read_gpr(di, dw);
      if (cr < 0 || rs < 0) return false;
      write_gpr(di, tb->emit_op(TV_TOP_SELECT, dw, cr, rs, rd), dw);
      continue;
    }
    if ((mn.rfind("movzb", 0) == 0 || mn.rfind("movzw", 0) == 0 || mn.rfind("movsb", 0) == 0 ||
         mn.rfind("movsw", 0) == 0 || mn == "movslq" || mn == "movsxd") && ops.size() == 2) {
      bool sgn = mn[3] == 's';
      uint32_t sw = mn[4] == 'b' ? 8 : mn[4] == 'w' ? 16 : 32;
      int di = -1; uint32_t dw = 0;
      if (!parse_x86_reg(ops[1], &di, &dw)) return false;
      int bidx = -1, eidx = -1;
      int low = -1;
      int slot_s = -1;
      if (ops[0].find('(') != std::string::npos && parse_stack_slot(ops[0], &slot_s)) {
        low = tb->ensure_width(slot_s, sw, false);
      } else if (ops[0].find('(') != std::string::npos && parse_x86_mem(ops[0], &bidx, &eidx, sw)) {
        low = tb->emit_op(TV_TOP_LOAD, sw, 0, eidx);
      } else {
        int si = -1; uint32_t srw = 0;
        if (!parse_x86_reg(ops[0], &si, &srw)) return false;
        low = tb->ensure_width(read_gpr(si, 64), sw, false);
      }
      write_gpr(di, tb->ensure_width(low, dw, sgn), dw);
      continue;
    }
    if ((mn == "leal" || mn == "leaq") && ops.size() == 2) {
      uint32_t dw = mn == "leal" ? 32 : 64;
      int di = -1; uint32_t drw = 0;
      if (!parse_x86_reg(ops[1], &di, &drw)) return false;
      size_t lp = ops[0].find('('), rp = ops[0].rfind(')');
      if (lp == std::string::npos || rp == std::string::npos) return false;
      std::string disp_s = trim_ws(ops[0].substr(0, lp));
      auto mops = split_asm_ops(ops[0].substr(lp + 1, rp - lp - 1));
      int acc = tb->emit_const(dw, 0);
      if (!disp_s.empty()) {
        uint64_t dv = 0;
        if (!parse_int_const(disp_s, dw, &dv)) return false;
        acc = tb->emit_const(dw, dv);
      }
      if (!mops.empty() && !mops[0].empty()) {
        int bi = -1; uint32_t bw = 0;
        if (!parse_x86_reg(mops[0], &bi, &bw)) return false;
        acc = tb->emit_op(TV_TOP_ADD, dw, acc, read_gpr(bi, dw));
      }
      if (mops.size() >= 2 && !mops[1].empty()) {
        int ii = -1; uint32_t iw = 0;
        if (!parse_x86_reg(mops[1], &ii, &iw)) return false;
        int iv = read_gpr(ii, dw);
        uint64_t sc = 1;
        if (mops.size() >= 3) parse_int_const(mops[2], dw, &sc);
        if (sc > 1) iv = tb->emit_op(TV_TOP_MUL, dw, iv, tb->emit_const(dw, sc));
        acc = tb->emit_op(TV_TOP_ADD, dw, acc, iv);
      }
      write_gpr(di, acc, dw);
      continue;
    }
    if (!parse_x86_alu(mn, ops, tb, is_slice_base, read_gpr, write_gpr, parse_opnd, parse_x86_mem, parse_stack_slot,
                       set_flag, fl_eq, fl_lt_s, fl_le_s, fl_lt_u, fl_le_u, fl_of, fl_sf)) {
      return false;
    }
  }
  for (const ArmAsmPatch &ap : patches) {
    if (!label_pc.count(ap.label) || label_pc[ap.label] <= ap.pc) return false;
    tb->insts[(size_t)ap.pc].b = label_pc[ap.label];
  }
  return !tb->insts.empty();
}

static bool parse_x86_64_func(const std::string &asm_text, const std::string &fn_sym,
                              const ProcDecl *proc, int mem_len, TargetIrBuild *tb) {
  auto trap_map = collect_trap_strings(asm_text);
  std::istringstream in(asm_text);
  std::string line;
  std::vector<std::string> body;
  bool in_fn = false;
  std::string sym1 = fn_sym + ":", sym2 = "_" + fn_sym + ":";
  while (std::getline(in, line)) {
    std::string t = trim_ws(line);
    if (!in_fn) {
      if (t.rfind(sym1, 0) == 0 || t.rfind(sym2, 0) == 0) in_fn = true;
    } else {
      if (t.rfind(".cfi_endproc", 0) == 0 || t.find("-- End function") != std::string::npos) break;
      size_t hc = t.find('#');
      if (hc != std::string::npos) t = trim_ws(t.substr(0, hc));
      if (t.empty() || t[0] == '.') continue;
      body.push_back(t);
    }
  }
  if (!in_fn || body.empty()) return false;

  std::vector<uint32_t> pwidths;
  uint32_t mem_ew = 0;
  for (const Param &prm : proc->params) {
    coax_t_CTIR_TypeTag ptag = COAX_CTIR_TypeTag_VOID;
    if (!type_to_ctir(prm.type, &ptag)) return false;
    if (ptag == COAX_CTIR_TypeTag_SLICE) {
      pwidths.push_back(64);
      coax_t_CTIR_TypeTag et = COAX_CTIR_TypeTag_VOID;
      if (slice_elem_ctir(prm.type, &et, nullptr)) mem_ew = CTIR_type_bits(et);
    } else {
      pwidths.push_back(CTIR_type_bits(ptag));
    }
  }
  coax_t_CTIR_TypeTag rtag = COAX_CTIR_TypeTag_VOID;
  if (!type_to_ctir(proc->ret, &rtag)) return false;
  uint32_t ret_w = rtag == COAX_CTIR_TypeTag_VOID ? 0 : CTIR_type_bits(rtag);
  tb->target = TV_TARGET_X86_64;
  tb->init_params(pwidths, ret_w, mem_ew, mem_ew ? mem_len : 0);

  static const int sysv_regs[6] = {7, 6, 2, 1, 8, 9};
  int gpr[16];
  bool is_slice_base[16] = {};
  for (int i = 0; i < 16; ++i) gpr[i] = tb->emit_const(64, 0);

  int hw_arg = 0;
  for (int32_t pi = 0; pi < proc->params.count; ++pi) {
    coax_t_CTIR_TypeTag ptag = COAX_CTIR_TypeTag_VOID;
    type_to_ctir(proc->params[pi].type, &ptag);
    if (ptag == COAX_CTIR_TypeTag_SLICE) {
      if (hw_arg + 1 >= 6) return false;
      is_slice_base[sysv_regs[hw_arg]] = true;
      int len64 = tb->emit_const(64, (uint64_t)mem_len);
      coax_t_TV_TargetInst mv{};
      mv.op = TV_TOP_MOV; mv.width = 64; mv.dst = gpr[sysv_regs[hw_arg + 1]]; mv.a = len64; mv.b = mv.c = -1;
      tb->insts.push_back(mv);
      hw_arg += 2;
    } else {
      if (hw_arg >= 6) return false;
      bool sgn = CTIR_type_is_signed(ptag);
      int ext = tb->ensure_width(pi, 64, sgn);
      coax_t_TV_TargetInst mv{};
      mv.op = TV_TOP_MOV; mv.width = 64; mv.dst = gpr[sysv_regs[hw_arg]]; mv.a = ext; mv.b = mv.c = -1;
      tb->insts.push_back(mv);
      hw_arg += 1;
    }
  }

  auto read_gpr = [&](int idx, uint32_t w) -> int { return tb->ensure_width(gpr[idx], w, false); };
  auto write_gpr = [&](int idx, int val_r, uint32_t w) {
    is_slice_base[idx] = false;
    int v64 = val_r;
    if (w == 32) v64 = tb->ensure_width(val_r, 64, false);
    else if (w < 32) {
      uint64_t mask = ~(CTIR_width_mask(w));
      int kept = tb->emit_op(TV_TOP_AND, 64, gpr[idx], tb->emit_const(64, mask));
      v64 = tb->emit_op(TV_TOP_OR, 64, kept, tb->ensure_width(val_r, 64, false));
    }
    coax_t_TV_TargetInst mv{};
    mv.op = TV_TOP_MOV; mv.width = 64; mv.dst = gpr[idx]; mv.a = v64; mv.b = mv.c = -1;
    tb->insts.push_back(mv);
  };
  std::map<int64_t, int> stack_slots;
  auto parse_stack_slot = [&](const std::string &op_s, int *slot_reg_out) -> bool {
    size_t lp = op_s.find('('), rp = op_s.rfind(')');
    if (lp == std::string::npos || rp == std::string::npos || rp <= lp) return false;
    std::string inner = trim_ws(op_s.substr(lp + 1, rp - lp - 1));
    if (inner != "%rbp" && inner != "%rsp") return false;
    std::string disp_s = trim_ws(op_s.substr(0, lp));
    int64_t disp = 0;
    if (!disp_s.empty()) {
      char *ep = nullptr;
      disp = strtoll(disp_s.c_str(), &ep, 0);
      if (!ep || *ep != '\0') return false;
    }
    int64_t skey = (inner == "%rsp" ? INT64_C(1000000) : INT64_C(0)) + disp;
    if (!stack_slots.count(skey)) stack_slots[skey] = tb->emit_const(64, 0);
    *slot_reg_out = stack_slots[skey];
    return true;
  };
  auto parse_opnd = [&](const std::string &s, uint32_t w) -> int {
    int ri = -1; uint32_t rw = 0;
    if (parse_x86_reg(s, &ri, &rw)) return read_gpr(ri, w);
    int sr = -1;
    if (s.find('(') != std::string::npos && parse_stack_slot(s, &sr)) return tb->ensure_width(sr, w, false);
    if (!s.empty() && s[0] == '$') {
      uint64_t cv = 0;
      if (parse_int_const(s.substr(1), w, &cv)) return tb->emit_const(w, cv);
    }
    return -1;
  };

  int fl_eq = tb->emit_const(1, 0), fl_lt_s = tb->emit_const(1, 0), fl_le_s = tb->emit_const(1, 0);
  int fl_lt_u = tb->emit_const(1, 0), fl_le_u = tb->emit_const(1, 0), fl_of = tb->emit_const(1, 0), fl_sf = tb->emit_const(1, 0);
  auto set_flag = [&](int dst_fl, int val) {
    coax_t_TV_TargetInst mv{};
    mv.op = TV_TOP_MOV; mv.width = 1; mv.dst = dst_fl; mv.a = val; mv.b = mv.c = -1;
    tb->insts.push_back(mv);
  };
  auto cond_reg = [&](const std::string &cc) -> int {
    if (cc == "e" || cc == "z") return fl_eq;
    if (cc == "ne" || cc == "nz") return tb->emit_op(TV_TOP_NOT, 1, fl_eq);
    if (cc == "l" || cc == "nge") return fl_lt_s;
    if (cc == "ge" || cc == "nl") return tb->emit_op(TV_TOP_NOT, 1, fl_lt_s);
    if (cc == "le" || cc == "ng") return fl_le_s;
    if (cc == "g" || cc == "nle") return tb->emit_op(TV_TOP_NOT, 1, fl_le_s);
    if (cc == "b" || cc == "c" || cc == "nae") return fl_lt_u;
    if (cc == "ae" || cc == "nc" || cc == "nb") return tb->emit_op(TV_TOP_NOT, 1, fl_lt_u);
    if (cc == "be" || cc == "na") return fl_le_u;
    if (cc == "a" || cc == "nbe") return tb->emit_op(TV_TOP_NOT, 1, fl_le_u);
    if (cc == "o") return fl_of;
    if (cc == "no") return tb->emit_op(TV_TOP_NOT, 1, fl_of);
    if (cc == "s") return fl_sf;
    if (cc == "ns") return tb->emit_op(TV_TOP_NOT, 1, fl_sf);
    return -1;
  };

  return parse_x86_64_body(body, ret_w, trap_map, tb, gpr, is_slice_base, read_gpr, write_gpr, parse_opnd, parse_stack_slot,
                           set_flag, cond_reg, fl_eq, fl_lt_s, fl_le_s, fl_lt_u, fl_le_u, fl_of, fl_sf);
}

static uint32_t ptx_type_w(const std::string &pt, bool *is_signed = nullptr) {
  if (is_signed) *is_signed = (!pt.empty() && pt[0] == 's');
  if (pt == "pred") return 1;
  if (pt == "s8" || pt == "u8" || pt == "b8") return 8;
  if (pt == "s16" || pt == "u16" || pt == "b16") return 16;
  if (pt == "s32" || pt == "u32" || pt == "b32" || pt == "f32") return 32;
  if (pt == "s64" || pt == "u64" || pt == "b64" || pt == "f64") return 64;
  return 0;
}

template <typename AllocReg, typename EmitP, typename GetOpnd>
static bool parse_ptx_inst(
    const std::string &mn, const std::vector<std::string> &ops, const ProcDecl *proc,
    const std::string &ret_ptr_param, const std::map<std::string, int> &param_idx,
    std::set<std::string> &ret_ptr_regs, std::set<std::string> &slice_base_regs,
    std::map<std::string, int> &slice_elem_idx, std::map<std::string, int> &reg_map,
    std::map<std::string, uint32_t> &reg_w, int &next_reg, int &ret_val_reg,
    uint32_t ret_w, uint32_t mem_ew, AllocReg &alloc_ptx_reg, EmitP &emit_p, GetOpnd &get_opnd) {
  std::vector<std::string> parts;
  {
    std::stringstream ss(mn);
    std::string item;
    while (std::getline(ss, item, '.')) parts.push_back(item);
  }
  if (parts.empty()) return false;
  std::string op0 = parts[0];
  bool is_s = false;
  (void)reg_map;
  (void)reg_w;
  uint32_t w = ptx_type_w(parts.back(), &is_s);
  uint32_t fm = (mn.find(".ftz") != std::string::npos || mn.find(".approx") != std::string::npos) ? TVP_FTZ_APPROX : 0;

  if (op0 == "ld" && parts.size() >= 3 && parts[1] == "param" && ops.size() == 2) {
    std::string dst = ops[0], src = ops[1];
    if (src.front() == '[' && src.back() == ']') src = src.substr(1, src.size() - 2);
    if (!ret_ptr_param.empty() && src == ret_ptr_param) {
      ret_ptr_regs.insert(dst);
      return true;
    }
    auto it = param_idx.find(src);
    if (it == param_idx.end()) return false;
    int pi = it->second;
    coax_t_CTIR_TypeTag pt = COAX_CTIR_TypeTag_VOID;
    type_to_ctir(proc->params[pi].type, &pt);
    if (pt == COAX_CTIR_TypeTag_SLICE) {
      slice_base_regs.insert(dst);
      return true;
    }
    uint32_t pw = CTIR_type_bits(pt);
    int dr = alloc_ptx_reg(dst, w);
    if (pw == w) emit_p(TVP_OP_MOV, w, dr, pi);
    else emit_p(TVP_OP_CVT, w, dr, pi, -1, -1, CTIR_type_is_signed(pt) ? TVP_SIGNED : 0, 0, pw);
    return true;
  }
  if (op0 == "cvta" && ops.size() == 2) {
    if (ret_ptr_regs.count(ops[1])) { ret_ptr_regs.insert(ops[0]); return true; }
    if (slice_base_regs.count(ops[1])) { slice_base_regs.insert(ops[0]); return true; }
    return false;
  }
  if (op0 == "st" && parts.size() >= 3 && parts[1] == "global" && ops.size() == 2) {
    std::string addr = ops[0];
    if (addr.front() == '[' && addr.back() == ']') addr = addr.substr(1, addr.size() - 2);
    if (ret_ptr_regs.count(addr)) {
      ret_val_reg = get_opnd(ops[1], ret_w);
      return ret_val_reg >= 0;
    }
    int eidx = -1;
    size_t pl = addr.find('+');
    std::string base = pl == std::string::npos ? addr : trim_ws(addr.substr(0, pl));
    if (slice_base_regs.count(base)) {
      uint64_t off = 0;
      if (pl != std::string::npos) parse_int_const(trim_ws(addr.substr(pl + 1)), 64, &off);
      eidx = get_opnd(std::to_string(off / (mem_ew ? mem_ew / 8 : 1)), 64);
    } else if (slice_elem_idx.count(base)) {
      eidx = slice_elem_idx[base];
    } else return false;
    int vr = get_opnd(ops[1], mem_ew);
    if (vr < 0) return false;
    emit_p(TVP_OP_ST_GLOBAL, mem_ew, -1, 0, eidx, vr);
    return true;
  }
  if (op0 == "ld" && parts.size() >= 3 && parts[1] == "global" && ops.size() == 2) {
    std::string addr = ops[1];
    if (addr.front() == '[' && addr.back() == ']') addr = addr.substr(1, addr.size() - 2);
    int eidx = -1;
    size_t pl = addr.find('+');
    std::string base = pl == std::string::npos ? addr : trim_ws(addr.substr(0, pl));
    if (slice_base_regs.count(base)) {
      uint64_t off = 0;
      if (pl != std::string::npos) parse_int_const(trim_ws(addr.substr(pl + 1)), 64, &off);
      eidx = get_opnd(std::to_string(off / (mem_ew ? mem_ew / 8 : 1)), 64);
    } else if (slice_elem_idx.count(base)) {
      eidx = slice_elem_idx[base];
    } else return false;
    int dr = alloc_ptx_reg(ops[0], mem_ew);
    emit_p(TVP_OP_LD_GLOBAL, mem_ew, dr, 0, eidx);
    if (w > mem_ew) {
      int wr = alloc_ptx_reg(ops[0], w);
      emit_p(TVP_OP_CVT, w, wr, dr, -1, -1, is_s ? TVP_SIGNED : 0, 0, mem_ew);
    }
    return true;
  }
  if (op0 == "add" && w == 64 && ops.size() == 3 && (slice_base_regs.count(ops[1]) || slice_base_regs.count(ops[2]))) {
    std::string off_tok = slice_base_regs.count(ops[1]) ? ops[2] : ops[1];
    int offr = get_opnd(off_tok, 64);
    if (offr < 0) return false;
    uint32_t bsz = mem_ew ? mem_ew / 8 : 1;
    if (bsz > 1) {
      int sh = get_opnd(std::to_string(bsz == 2 ? 1 : bsz == 4 ? 2 : 3), 64);
      int idxr = next_reg++;
      emit_p(TVP_OP_SHR, 64, idxr, offr, sh);
      slice_elem_idx[ops[0]] = idxr;
    } else {
      slice_elem_idx[ops[0]] = offr;
    }
    return true;
  }
  if (op0 == "mov" && ops.size() == 2 && w) {
    int sr = get_opnd(ops[1], w);
    if (sr < 0) return false;
    int dr = alloc_ptx_reg(ops[0], w);
    emit_p(TVP_OP_MOV, w, dr, sr);
    return true;
  }
  if (op0 == "cvt" && parts.size() >= 3 && ops.size() == 2) {
    bool dst_s = false, src_s = false;
    uint32_t dw = ptx_type_w(parts[parts.size() - 2], &dst_s);
    uint32_t sw = ptx_type_w(parts.back(), &src_s);
    if (!dw || !sw) return false;
    int sr = get_opnd(ops[1], sw);
    if (sr < 0) return false;
    int dr = alloc_ptx_reg(ops[0], dw);
    emit_p(TVP_OP_CVT, dw, dr, sr, -1, -1, src_s ? TVP_SIGNED : 0, 0, sw);
    return true;
  }
  if (op0 == "bfe" && ops.size() == 4 && w) {
    int sr = get_opnd(ops[1], w);
    uint64_t lsb = 0, len = 0;
    parse_int_const(ops[2], 64, &lsb);
    parse_int_const(ops[3], 64, &len);
    if (sr < 0 || (len != 8 && len != 16)) return false;
    int cur = sr;
    if (lsb > 0) {
      int shr_r = next_reg++;
      emit_p(TVP_OP_SHR, w, shr_r, sr, get_opnd(std::to_string(lsb), w));
      cur = shr_r;
    }
    int tr = next_reg++;
    emit_p(TVP_OP_CVT, (uint32_t)len, tr, cur, -1, -1, 0, 0, w);
    int dr = alloc_ptx_reg(ops[0], w);
    emit_p(TVP_OP_CVT, w, dr, tr, -1, -1, is_s ? TVP_SIGNED : 0, 0, (uint32_t)len);
    return true;
  }
  if (op0 == "shf" && ops.size() == 4 && w == 32) {
    // shf.r.wrap.b32 d, lo, hi, amt  (funnel shift!)
    bool is_r = parts.size() >= 2 && parts[1] == "r";
    int rlo = get_opnd(ops[1], 32), rhi = get_opnd(ops[2], 32), rc = get_opnd(ops[3], 32);
    if (rlo < 0 || rhi < 0 || rc < 0) return false;
    int sh = next_reg++; emit_p(TVP_OP_AND, 32, sh, rc, get_opnd("31", 32));
    int iz = next_reg++; emit_p(TVP_OP_SETP, 1, iz, sh, get_opnd("0", 32), -1, 0, 0);
    int d32 = next_reg++; emit_p(TVP_OP_SUB, 32, d32, get_opnd("32", 32), sh);
    int csh = next_reg++; emit_p(TVP_OP_AND, 32, csh, d32, get_opnd("31", 32));
    int p1 = next_reg++, p2 = next_reg++, cb = next_reg++;
    if (is_r) {
      emit_p(TVP_OP_SHR, 32, p1, rlo, sh);
      emit_p(TVP_OP_SHL, 32, p2, rhi, csh);
    } else {
      emit_p(TVP_OP_SHL, 32, p1, rhi, sh);
      emit_p(TVP_OP_SHR, 32, p2, rlo, csh);
    }
    emit_p(TVP_OP_OR, 32, cb, p1, p2);
    int dr = alloc_ptx_reg(ops[0], 32);
    emit_p(TVP_OP_SELP, 32, dr, iz, is_r ? rlo : rhi, cb);
    return true;
  }
  if (op0 == "dp4a" && ops.size() == 4 && w == 32) {
    int ra = get_opnd(ops[1], 32), rb = get_opnd(ops[2], 32), rc = get_opnd(ops[3], 32);
    if (ra < 0 || rb < 0 || rc < 0) return false;
    int dr = alloc_ptx_reg(ops[0], 32);
    emit_p(TVP_OP_DP4A_S32, 32, dr, ra, rb, rc);
    return true;
  }
  if (op0 == "mad" && ops.size() == 4 && w) {
    int ra = get_opnd(ops[1], w), rb = get_opnd(ops[2], w), rc = get_opnd(ops[3], w);
    if (ra < 0 || rb < 0 || rc < 0) return false;
    int dr = alloc_ptx_reg(ops[0], w);
    emit_p(TVP_OP_MAD_LO, w, dr, ra, rb, rc);
    return true;
  }
  if (op0 == "selp" && ops.size() == 4 && w) {
    int rt = get_opnd(ops[1], w), rf = get_opnd(ops[2], w), rp = get_opnd(ops[3], 1);
    if (rt < 0 || rf < 0 || rp < 0) return false;
    int dr = alloc_ptx_reg(ops[0], w);
    emit_p(TVP_OP_SELP, w, dr, rp, rt, rf);
    return true;
  }
  if (op0 == "setp" && parts.size() >= 3 && ops.size() == 3) {
    std::string cmp = parts[1];
    bool is_f = parts.back()[0] == 'f';
    int ra = get_opnd(ops[1], w), rb = get_opnd(ops[2], w);
    if (ra < 0 || rb < 0) return false;
    int dr = alloc_ptx_reg(ops[0], 1);
    if (is_f) {
      uint64_t fimm = (cmp == "eq" || cmp == "equ") ? 0 : (cmp == "ne" || cmp == "neu") ? 1
                    : (cmp == "lt" || cmp == "ltu") ? 2 : (cmp == "le" || cmp == "leu") ? 3
                    : (cmp == "gt" || cmp == "gtu") ? 4 : 5;
      emit_p(TVP_OP_FCMP, 1, dr, ra, rb, -1, fm, fimm);
      return true;
    }
    bool swp = false;
    uint64_t imm = 0;
    if (cmp == "eq") imm = 0;
    else if (cmp == "ne") imm = 1;
    else if (cmp == "lt" || cmp == "lo") imm = is_s ? 4 : 2;
    else if (cmp == "le" || cmp == "ls") imm = is_s ? 5 : 3;
    else if (cmp == "gt" || cmp == "hi") { imm = is_s ? 4 : 2; swp = true; }
    else if (cmp == "ge" || cmp == "hs") { imm = is_s ? 5 : 3; swp = true; }
    else return false;
    emit_p(TVP_OP_SETP, 1, dr, swp ? rb : ra, swp ? ra : rb, -1, 0, imm);
    return true;
  }
  if ((op0 == "neg" || op0 == "not" || op0 == "cnot") && ops.size() == 2 && w) {
    int ra = get_opnd(ops[1], w);
    if (ra < 0) return false;
    int dr = alloc_ptx_reg(ops[0], w);
    bool is_f = parts.back()[0] == 'f';
    uint32_t top = op0 == "not" ? TVP_OP_NOT : op0 == "cnot" ? TVP_OP_CNOT : (is_f ? TVP_OP_FNEG : TVP_OP_NEG);
    emit_p(top, w, dr, ra, -1, -1, fm);
    return true;
  }
  if (ops.size() == 3 && w) {
    uint32_t sw_b = (op0 == "shl" || op0 == "shr") ? 32 : w;
    int ra = get_opnd(ops[1], w), rb = get_opnd(ops[2], sw_b);
    if (ra < 0 || rb < 0) return false;
    if (sw_b != w) {
      int nr = next_reg++;
      emit_p(TVP_OP_CVT, w, nr, rb, -1, -1, 0, 0, sw_b);
      rb = nr;
    }
    bool is_f = parts.back()[0] == 'f';
    uint32_t top = op0 == "add" ? (is_f ? TVP_OP_FADD : TVP_OP_ADD)
                 : op0 == "sub" ? (is_f ? TVP_OP_FSUB : TVP_OP_SUB)
                 : op0 == "mul" ? (is_f ? TVP_OP_FMUL : TVP_OP_MUL_LO)
                 : op0 == "div" ? (is_f ? TVP_OP_FDIV : TVP_OP_DIV)
                 : op0 == "rem" ? TVP_OP_REM
                 : op0 == "shl" ? TVP_OP_SHL : op0 == "shr" ? TVP_OP_SHR
                 : op0 == "and" ? TVP_OP_AND : op0 == "or" ? TVP_OP_OR : op0 == "xor" ? TVP_OP_XOR : 0;
    if (!top) return false;
    int dr = alloc_ptx_reg(ops[0], w);
    emit_p(top, w, dr, ra, rb, -1, (is_s ? TVP_SIGNED : 0) | fm);
    return true;
  }
  return false;
}

static bool parse_ptx_func(const std::string &ptx_text, const ProcDecl *proc, int mem_len,
                           std::vector<coax_t_TVP_Inst> *out_insts, coax_t_TVP_Prog *out_prog) {
  std::istringstream in(ptx_text);
  std::string line;
  std::vector<std::string> param_names;
  std::vector<std::string> body;
  bool seen_entry = false, in_body = false;

  while (std::getline(in, line)) {
    size_t sl = line.find("//");
    if (sl != std::string::npos) line = line.substr(0, sl);
    std::string t = trim_ws(line);
    if (t.empty()) continue;
    if (!seen_entry) {
      if (t.find(".entry ") != std::string::npos || t.find(".func ") != std::string::npos) seen_entry = true;
      continue;
    }
    if (!in_body) {
      if (t.rfind(".param ", 0) == 0) {
        std::string p = clean_tok(t);
        if (!p.empty() && p.back() == ';') p.pop_back();
        auto pt = split_ws(p);
        if (!pt.empty()) param_names.push_back(clean_tok(pt.back()));
      }
      if (t.find('{') != std::string::npos) in_body = true;
      continue;
    }
    if (t[0] == '}') break;
    if (t.rfind(".reg ", 0) == 0 || t.rfind(".loc ", 0) == 0 || t.rfind(".pragma ", 0) == 0) continue;
    body.push_back(t);
  }
  if (!in_body || body.empty()) return false;

  coax_t_CTIR_TypeTag rtag = COAX_CTIR_TypeTag_VOID;
  if (!type_to_ctir(proc->ret, &rtag)) return false;
  uint32_t ret_w = rtag == COAX_CTIR_TypeTag_VOID ? 0 : CTIR_type_bits(rtag);
  bool has_ret_out_ptr = (ret_w > 0 && param_names.size() == (size_t)proc->params.count + 1);

  uint32_t mem_ew = 0;
  for (const Param &prm : proc->params) {
    coax_t_CTIR_TypeTag et = COAX_CTIR_TypeTag_VOID;
    if (slice_elem_ctir(prm.type, &et, nullptr)) mem_ew = CTIR_type_bits(et);
  }

  out_insts->clear();
  int next_reg = (int)proc->params.count;
  std::map<std::string, int> reg_map;
  std::map<std::string, uint32_t> reg_w;
  std::map<std::string, int> param_idx;
  size_t p_off = has_ret_out_ptr ? 1 : 0;
  std::string ret_ptr_param = has_ret_out_ptr ? param_names[0] : "";
  for (int32_t pi = 0; pi < proc->params.count; ++pi) {
    if (p_off + (size_t)pi < param_names.size()) param_idx[param_names[p_off + (size_t)pi]] = pi;
    coax_t_CTIR_TypeTag pt = COAX_CTIR_TypeTag_VOID;
    type_to_ctir(proc->params[pi].type, &pt);
    reg_w["__param_" + std::to_string(pi)] = pt == COAX_CTIR_TypeTag_SLICE ? 64 : CTIR_type_bits(pt);
  }

  std::set<std::string> ret_ptr_regs;
  std::set<std::string> slice_base_regs;
  std::map<std::string, int> slice_elem_idx;
  int ret_val_reg = -1;

  auto alloc_ptx_reg = [&](const std::string &nm, uint32_t w) -> int {
    if (reg_map.count(nm) && reg_w[nm] == w) return reg_map[nm];
    int r = next_reg++;
    reg_map[nm] = r;
    reg_w[nm] = w;
    return r;
  };
  auto emit_p = [&](uint32_t op, uint32_t w, int dst, int a = -1, int b = -1, int c = -1, uint32_t fl = 0, uint64_t imm = 0, uint32_t sw = 0) {
    coax_t_TVP_Inst ins{};
    ins.op = op; ins.width = w; ins.src_width = sw; ins.flags = fl;
    ins.dst = dst; ins.a = a; ins.b = b; ins.c = c; ins.imm = imm;
    out_insts->push_back(ins);
  };
  auto get_opnd = [&](const std::string &raw, uint32_t w) -> int {
    std::string s = clean_tok(raw);
    if (!s.empty() && s.back() == ';') s.pop_back();
    if (reg_map.count(s)) {
      int r = reg_map[s];
      uint32_t rw = reg_w[s];
      if (rw == w) return r;
      int nr = next_reg++;
      emit_p(TVP_OP_CVT, w, nr, r, -1, -1, 0, 0, rw);
      return nr;
    }
    if (s.rfind("0f", 0) == 0 || s.rfind("0F", 0) == 0) {
      uint64_t v = strtoull(s.substr(2).c_str(), nullptr, 16);
      int nr = next_reg++;
      emit_p(TVP_OP_CONST, 32, nr, -1, -1, -1, 0, v & 0xffffffffu);
      return nr;
    }
    if (s.rfind("0d", 0) == 0 || s.rfind("0D", 0) == 0) {
      uint64_t v = strtoull(s.substr(2).c_str(), nullptr, 16);
      int nr = next_reg++;
      emit_p(TVP_OP_CONST, 64, nr, -1, -1, -1, 0, v);
      return nr;
    }
    uint64_t cv = 0;
    if (parse_int_const(s, w, &cv)) {
      int nr = next_reg++;
      emit_p(TVP_OP_CONST, w, nr, -1, -1, -1, 0, cv);
      return nr;
    }
    return -1;
  };

  std::map<std::string, int> label_pc;
  struct PtxPatch { int pc; std::string lbl; };
  std::vector<PtxPatch> patches;

  for (std::string l : body) {
    if (l.back() == ':') {
      label_pc[l.substr(0, l.size() - 1)] = (int)out_insts->size();
      continue;
    }
    if (l.back() == ';') l.pop_back();
    l = trim_ws(l);
    int pred_reg = -1;
    bool pred_neg = false;
    if (!l.empty() && l[0] == '@') {
      size_t sp = l.find_first_of(" \t");
      if (sp == std::string::npos) return false;
      std::string ptok = l.substr(1, sp - 1);
      if (!ptok.empty() && ptok[0] == '!') { pred_neg = true; ptok = ptok.substr(1); }
      if (!reg_map.count(ptok)) return false;
      pred_reg = reg_map[ptok];
      if (pred_neg) {
        int nr = next_reg++;
        emit_p(TVP_OP_NOT, 1, nr, pred_reg);
        pred_reg = nr;
      }
      l = trim_ws(l.substr(sp + 1));
    }
    size_t sp = l.find_first_of(" \t");
    std::string mn = sp == std::string::npos ? l : l.substr(0, sp);
    std::vector<std::string> ops = sp == std::string::npos ? std::vector<std::string>{} : split_asm_ops(l.substr(sp + 1));

    if (mn == "ret") {
      if (pred_reg >= 0) return false;
      emit_p(TVP_OP_RET, 0, -1, ret_w > 0 ? ret_val_reg : -1);
      continue;
    }
    if (mn == "trap" || mn.rfind("trap", 0) == 0) {
      int pr = pred_reg >= 0 ? pred_reg : get_opnd("1", 1);
      uint64_t tk = ops.empty() ? (uint64_t)COAX_CTIR_TrapKind_ASSERT_FAILED : strtoull(ops[0].c_str(), nullptr, 10);
      if (tk == 0) tk = COAX_CTIR_TrapKind_ASSERT_FAILED;
      emit_p(TVP_OP_TRAP_IF, 0, -1, pr, -1, -1, 0, tk);
      continue;
    }
    if (mn == "bra" || mn == "bra.uni") {
      if (ops.size() != 1) return false;
      int pc = (int)out_insts->size();
      emit_p(TVP_OP_BRA, 0, -1, pred_reg, 0);
      patches.push_back({pc, ops[0]});
      continue;
    }
    if (!parse_ptx_inst(mn, ops, proc, ret_ptr_param, param_idx, ret_ptr_regs, slice_base_regs, slice_elem_idx,
                        reg_map, reg_w, next_reg, ret_val_reg, ret_w, mem_ew, alloc_ptx_reg, emit_p, get_opnd)) {
      return false;
    }
  }
  for (const PtxPatch &pp : patches) {
    if (!label_pc.count(pp.lbl)) return false;
    (*out_insts)[(size_t)pp.pc].b = label_pc[pp.lbl];
  }
  out_prog->param_count = (int)proc->params.count;
  out_prog->reg_count = next_reg;
  out_prog->ret_width = ret_w;
  out_prog->mem_elem_width = mem_ew;
  out_prog->mem_len = mem_ew ? mem_len : 0;
  out_prog->insts = {out_insts->data(), (int64_t)out_insts->size()};
  return !out_insts->empty();
}

}  // namespace ctir_tv
}  // namespace coax
