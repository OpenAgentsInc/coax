// CTIR lowering, three-way differential lockstep (Evaluator == CTIR == C11, E0720),
// and multi-target Translation Validation (`coax verify-codegen`, E0721, coax.tv.v1) (#33).
// Backed by `#authority;` Coax modules under `lib/compiler/ctir/{ir,semantics,lower,tv_llvm,tv_ptx,tv_spirv}.coax`.

#include "coax.h"
#ifndef COAX_BOOTSTRAP_IMPORTER

namespace coax {
namespace ctir_tv {

static constexpr uint32_t TV_TARGET_LLVM   = 0, TV_TARGET_ARM64 = 1, TV_TARGET_X86_64 = 2, TV_TARGET_PTX = 3, TV_TARGET_SPIRV = 4;
static constexpr uint32_t TV_FAIL_NONE = 0, TV_FAIL_INVALID = 1, TV_FAIL_BUDGET = 2, TV_FAIL_TARGET_UB = 3,
                          TV_FAIL_TRAP_MISMATCH = 4, TV_FAIL_RET_MISMATCH = 5, TV_FAIL_MEM_MISMATCH = 6,
                          TV_FAIL_STORE_BEFORE_TRAP = 7, TV_FAIL_UNSOUND_NO_TRAPS = 8, TV_FAIL_FASTMATH_STRICT = 9;
static constexpr uint32_t TV_FLAG_NSW = 1, TV_FLAG_NUW = 2, TV_FLAG_TOTAL_DIV = 4, TV_FLAG_X86_IDIV = 8,
                          TV_FLAG_MASK_W = 16, TV_FLAG_MASK_X86 = 32, TV_FLAG_CLAMP_PTX = 64, TV_FLAG_FASTMATH = 128;
static constexpr uint32_t TV_TOP_CONST = 1, TV_TOP_MOV = 2, TV_TOP_ADD = 3, TV_TOP_SUB = 4, TV_TOP_MUL = 5, TV_TOP_NEG = 6,
                          TV_TOP_UDIV = 7, TV_TOP_SDIV = 8, TV_TOP_UREM = 9, TV_TOP_SREM = 10,
                          TV_TOP_SHL = 11, TV_TOP_LSHR = 12, TV_TOP_ASHR = 13,
                          TV_TOP_AND = 14, TV_TOP_OR = 15, TV_TOP_XOR = 16, TV_TOP_NOT = 17,
                          TV_TOP_ZEXT = 18, TV_TOP_SEXT = 19, TV_TOP_TRUNC = 20,
                          TV_TOP_ICMP = 21, TV_TOP_SELECT = 22, TV_TOP_OVF_S = 23, TV_TOP_OVF_U = 24,
                          TV_TOP_LOAD = 25, TV_TOP_STORE = 26, TV_TOP_TRAP_IF = 27, TV_TOP_FP_OP = 28,
                          TV_TOP_DP4A_S32 = 29, TV_TOP_BR = 30, TV_TOP_BR_COND = 31, TV_TOP_RET = 32;
static constexpr uint32_t TVP_SIGNED = 1, TVP_FTZ_APPROX = 2;
static constexpr uint32_t TVP_OP_CONST = 1, TVP_OP_MOV = 2, TVP_OP_ADD = 3, TVP_OP_SUB = 4, TVP_OP_MUL_LO = 5,
                          TVP_OP_MAD_LO = 6, TVP_OP_NEG = 7, TVP_OP_DIV = 8, TVP_OP_REM = 9,
                          TVP_OP_SHL = 10, TVP_OP_SHR = 11, TVP_OP_AND = 12, TVP_OP_OR = 13, TVP_OP_XOR = 14,
                          TVP_OP_NOT = 15, TVP_OP_CNOT = 16, TVP_OP_CVT = 17, TVP_OP_SETP = 18, TVP_OP_SELP = 19,
                          TVP_OP_DP4A_S32 = 20, TVP_OP_FADD = 21, TVP_OP_FSUB = 22, TVP_OP_FMUL = 23,
                          TVP_OP_FDIV = 24, TVP_OP_FNEG = 25, TVP_OP_FCMP = 26,
                          TVP_OP_LD_GLOBAL = 27, TVP_OP_ST_GLOBAL = 28, TVP_OP_TRAP_IF = 29, TVP_OP_BRA = 30, TVP_OP_RET = 31;

static bool type_to_ctir(Type t, coax_t_CTIR_TypeTag *out) {
  if (!t) return false;
  if (t->physical) t = t->physical;
  if (t == &T_VOID) { *out = COAX_CTIR_TypeTag_VOID; return true; }
  if (t == &T_BOOL) { *out = COAX_CTIR_TypeTag_BOOL; return true; }
  if (t->kind == TypeKind::enum_ && t->elem) t = t->elem;
  if (t->kind == TypeKind::integer) {
    if (t->is_signed) {
      *out = t->bits == 8 ? COAX_CTIR_TypeTag_S8 : t->bits == 16 ? COAX_CTIR_TypeTag_S16
           : t->bits == 32 ? COAX_CTIR_TypeTag_S32 : COAX_CTIR_TypeTag_S64;
      return t->bits == 8 || t->bits == 16 || t->bits == 32 || t->bits == 64;
    }
    *out = t->bits == 8 ? COAX_CTIR_TypeTag_U8 : t->bits == 16 ? COAX_CTIR_TypeTag_U16
         : t->bits == 32 ? COAX_CTIR_TypeTag_U32 : COAX_CTIR_TypeTag_U64;
    return t->bits == 8 || t->bits == 16 || t->bits == 32 || t->bits == 64;
  }
  if (t->kind == TypeKind::floating) {
    if (t->bits == 32) { *out = COAX_CTIR_TypeTag_F32; return true; }
    if (t->bits == 64) { *out = COAX_CTIR_TypeTag_F64; return true; }
    return false;
  }
  if (t == &T_STRING) { *out = COAX_CTIR_TypeTag_SLICE; return true; }
  if ((t->kind == TypeKind::view || t->kind == TypeKind::array) && t->elem) {
    coax_t_CTIR_TypeTag et = COAX_CTIR_TypeTag_INVALID;
    if (type_to_ctir(t->elem, &et) && CTIR_type_is_scalar(et)) {
      *out = COAX_CTIR_TypeTag_SLICE;
      return true;
    }
  }
  return false;
}

static bool slice_elem_ctir(Type t, coax_t_CTIR_TypeTag *elem_out, bool *ro_out) {
  if (!t) return false;
  if (t == &T_STRING) {
    *elem_out = COAX_CTIR_TypeTag_U8;
    if (ro_out) *ro_out = true;
    return true;
  }
  if ((t->kind == TypeKind::view || t->kind == TypeKind::array) && t->elem) {
    if (!type_to_ctir(t->elem, elem_out) || !CTIR_type_is_scalar(*elem_out)) return false;
    if (ro_out) *ro_out = (t->kind == TypeKind::view && t->length != 0);
    return true;
  }
  return false;
}

struct BuiltCtirArena {
  std::vector<coax_t_CTIR_Proc> procs;
  std::vector<coax_t_CTIR_Inst> insts;
  std::vector<coax_t_CTIR_TypeTag> reg_types;
  std::vector<coax_t_CTIR_MemSlot> mem_slots;
  std::vector<int64_t> call_args;
  coax_t_CTIR_BuildState state{};
  coax_t_CTIR_Builder bld{};

  void init(size_t max_p = 256, size_t max_i = 4096, size_t max_r = 2048, size_t max_m = 128, size_t max_a = 1024) {
    procs.assign(max_p, {});
    insts.assign(max_i, {});
    reg_types.assign(max_r, COAX_CTIR_TypeTag_VOID);
    mem_slots.assign(max_m, {});
    call_args.assign(max_a, 0);
    state = {};
    bld.procs = {procs.data(), (int64_t)procs.size()};
    bld.insts = {insts.data(), (int64_t)insts.size()};
    bld.reg_types = {reg_types.data(), (int64_t)reg_types.size()};
    bld.mem_slots = {mem_slots.data(), (int64_t)mem_slots.size()};
    bld.call_args = {call_args.data(), (int64_t)call_args.size()};
    bld.state = {&state, 1};
    CTIR_builder_init(bld);
  }

  coax_t_CTIR_Module module() const { return CTIR_built_module(bld); }
};

struct LoopFixup {
  std::vector<int64_t> break_pcs;
  std::vector<int64_t> continue_pcs;
  size_t defer_floor = 0;
};

struct CtirLowerCtx {
  const File *file = nullptr;
  BuiltCtirArena *arena = nullptr;
  std::map<const ProcDecl *, int64_t> proc_ids;
  bool wrapping_mode = false;
  bool unroll_loops = false;
  int inline_depth = 0;

  std::vector<std::pair<std::string, int64_t>> locals;
  std::vector<const Stmt *> defers;
  std::vector<LoopFixup> loops;
  int64_t tx_depth = 0;
  coax_t_CTIR_TypeTag cur_ret_tag = COAX_CTIR_TypeTag_VOID;
  bool inline_mode = false;
  int64_t inline_ret_reg = -1;
  std::vector<int64_t> inline_exit_pcs;
  bool ok = true;

  int64_t lookup(Str s) const {
    std::string name(s.data, (size_t)s.count);
    for (size_t i = locals.size(); i-- > 0;) {
      if (locals[i].first == name) return locals[i].second;
    }
    return -1;
  }

  int64_t emit_ins(coax_t_CTIR_Op op, coax_t_CTIR_TypeTag ty, int64_t dst, int64_t a = -1, int64_t b = -1, int64_t c = -1, uint64_t imm = 0) {
    coax_t_CTIR_Inst ins{};
    ins.op = op;
    ins.type = ty;
    ins.dst = dst;
    ins.a = a;
    ins.b = b;
    ins.c = c;
    ins.imm = imm;
    int64_t pc = CTIR_emit(arena->bld, ins);
    if (pc < 0) ok = false;
    return pc;
  }

  int64_t new_reg(coax_t_CTIR_TypeTag ty) {
    int64_t r = CTIR_alloc_reg(arena->bld, ty);
    if (r < 0) ok = false;
    return r;
  }

  void emit_defers_from(size_t floor) {
    for (size_t i = defers.size(); i > floor; --i) {
      lower_stmt(defers[i - 1]);
    }
  }

  int64_t lower_const_val(const Value &v, Type t);
  int64_t lower_binary_op(Tok op, Type res_ty, Type op_ty, int64_t ra, int64_t rb);
  int64_t lower_expr(const Expr *e);
  void lower_stmt(const Stmt *s);
  bool lower_proc_body(const ProcDecl *p);
};

int64_t CtirLowerCtx::lower_const_val(const Value &v, Type t) {
  coax_t_CTIR_TypeTag tag = COAX_CTIR_TypeTag_INVALID;
  if (!type_to_ctir(t, &tag) || !CTIR_type_is_scalar(tag)) { ok = false; return -1; }
  int64_t r = new_reg(tag);
  if (tag == COAX_CTIR_TypeTag_BOOL) {
    emit_ins(COAX_CTIR_Op_CONST_BOOL, tag, r, -1, -1, -1, v.bits ? 1 : 0);
  } else if (CTIR_type_is_float(tag)) {
    uint64_t raw = 0;
    if (tag == COAX_CTIR_TypeTag_F32) {
      float fv = (float)v.f;
      uint32_t b32 = 0;
      memcpy(&b32, &fv, 4);
      raw = b32;
    } else {
      memcpy(&raw, &v.f, 8);
    }
    emit_ins(COAX_CTIR_Op_CONST_F64, tag, r, -1, -1, -1, raw);
  } else {
    uint64_t mask = CTIR_width_mask(CTIR_type_bits(tag));
    emit_ins(COAX_CTIR_Op_CONST_INT, tag, r, -1, -1, -1, v.bits & mask);
  }
  return r;
}

int64_t CtirLowerCtx::lower_binary_op(Tok op, Type res_ty, Type op_ty, int64_t ra, int64_t rb) {
  coax_t_CTIR_TypeTag rtag = COAX_CTIR_TypeTag_INVALID, otag = COAX_CTIR_TypeTag_INVALID;
  if (!type_to_ctir(res_ty, &rtag) || !type_to_ctir(op_ty, &otag)) { ok = false; return -1; }
  int64_t dst = new_reg(rtag);
  bool flt = CTIR_type_is_float(otag);
  switch (op) {
    case Tok::plus:
      emit_ins(flt ? COAX_CTIR_Op_FADD : (wrapping_mode ? COAX_CTIR_Op_ADD_WRAP : COAX_CTIR_Op_ADD_CHK), rtag, dst, ra, rb);
      return dst;
    case Tok::minus:
      emit_ins(flt ? COAX_CTIR_Op_FSUB : (wrapping_mode ? COAX_CTIR_Op_SUB_WRAP : COAX_CTIR_Op_SUB_CHK), rtag, dst, ra, rb);
      return dst;
    case Tok::star:
      emit_ins(flt ? COAX_CTIR_Op_FMUL : (wrapping_mode ? COAX_CTIR_Op_MUL_WRAP : COAX_CTIR_Op_MUL_CHK), rtag, dst, ra, rb);
      return dst;
    case Tok::slash:
      emit_ins(flt ? COAX_CTIR_Op_FDIV : COAX_CTIR_Op_DIV, rtag, dst, ra, rb);
      return dst;
    case Tok::percent:
      if (flt) { ok = false; return -1; }
      emit_ins(COAX_CTIR_Op_REM, rtag, dst, ra, rb);
      return dst;
    case Tok::amp: emit_ins(COAX_CTIR_Op_BIT_AND, rtag, dst, ra, rb); return dst;
    case Tok::pipe: emit_ins(COAX_CTIR_Op_BIT_OR, rtag, dst, ra, rb); return dst;
    case Tok::caret: emit_ins(COAX_CTIR_Op_BIT_XOR, rtag, dst, ra, rb); return dst;
    case Tok::shl: emit_ins(COAX_CTIR_Op_SHL, rtag, dst, ra, rb); return dst;
    case Tok::shr: emit_ins(COAX_CTIR_Op_SHR, rtag, dst, ra, rb); return dst;
    case Tok::eqeq:
      emit_ins(flt ? COAX_CTIR_Op_FCMP : COAX_CTIR_Op_CMP_EQ, rtag, dst, ra, rb, -1, flt ? 0 : 0);
      return dst;
    case Tok::noteq:
      emit_ins(flt ? COAX_CTIR_Op_FCMP : COAX_CTIR_Op_CMP_NE, rtag, dst, ra, rb, -1, flt ? 1 : 0);
      return dst;
    case Tok::lt:
      emit_ins(flt ? COAX_CTIR_Op_FCMP : COAX_CTIR_Op_CMP_LT, rtag, dst, ra, rb, -1, flt ? 2 : 0);
      return dst;
    case Tok::le:
      emit_ins(flt ? COAX_CTIR_Op_FCMP : COAX_CTIR_Op_CMP_LE, rtag, dst, ra, rb, -1, flt ? 3 : 0);
      return dst;
    case Tok::gt:
      if (flt) emit_ins(COAX_CTIR_Op_FCMP, rtag, dst, ra, rb, -1, 4);
      else emit_ins(COAX_CTIR_Op_CMP_LT, rtag, dst, rb, ra);
      return dst;
    case Tok::ge:
      if (flt) emit_ins(COAX_CTIR_Op_FCMP, rtag, dst, ra, rb, -1, 5);
      else emit_ins(COAX_CTIR_Op_CMP_LE, rtag, dst, rb, ra);
      return dst;
    default:
      ok = false;
      return -1;
  }
}

int64_t CtirLowerCtx::lower_expr(const Expr *e) {
  if (!e || !ok) { ok = false; return -1; }
  coax_t_CTIR_TypeTag tag = COAX_CTIR_TypeTag_INVALID;
  if (!type_to_ctir(e->type, &tag)) { ok = false; return -1; }

  switch (e->kind) {
    case ExprKind::int_lit:
    case ExprKind::enum_value: {
      int64_t r = new_reg(tag);
      uint64_t mask = CTIR_width_mask(CTIR_type_bits(tag));
      emit_ins(COAX_CTIR_Op_CONST_INT, tag, r, -1, -1, -1, e->int_value & mask);
      return r;
    }
    case ExprKind::bool_lit: {
      int64_t r = new_reg(COAX_CTIR_TypeTag_BOOL);
      emit_ins(COAX_CTIR_Op_CONST_BOOL, COAX_CTIR_TypeTag_BOOL, r, -1, -1, -1, e->int_value ? 1 : 0);
      return r;
    }
    case ExprKind::float_lit: {
      Value v{};
      v.type = e->type;
      v.f = e->float_value;
      return lower_const_val(v, e->type);
    }
    case ExprKind::ct_value:
      if (!e->ct) { ok = false; return -1; }
      return lower_const_val(*e->ct, e->type);
    case ExprKind::string_lit: {
      int64_t mid = CTIR_alloc_mem(arena->bld, COAX_CTIR_TypeTag_U8, e->text.count, true);
      if (mid < 0) { ok = false; return -1; }
      // Materialize string literal bytes into a writable scratch slot, then expose slice:
      int64_t wmid = CTIR_alloc_mem(arena->bld, COAX_CTIR_TypeTag_U8, e->text.count, false);
      if (wmid < 0) { ok = false; return -1; }
      int64_t sreg = new_reg(COAX_CTIR_TypeTag_SLICE);
      emit_ins(COAX_CTIR_Op_SLICE_MAKE, COAX_CTIR_TypeTag_SLICE, sreg, wmid);
      for (int64_t i = 0; i < e->text.count && ok; ++i) {
        int64_t ir = new_reg(COAX_CTIR_TypeTag_S64);
        int64_t vr = new_reg(COAX_CTIR_TypeTag_U8);
        emit_ins(COAX_CTIR_Op_CONST_INT, COAX_CTIR_TypeTag_S64, ir, -1, -1, -1, (uint64_t)i);
        emit_ins(COAX_CTIR_Op_CONST_INT, COAX_CTIR_TypeTag_U8, vr, -1, -1, -1, (uint8_t)e->text.data[i]);
        emit_ins(COAX_CTIR_Op_SLICE_STORE, COAX_CTIR_TypeTag_VOID, -1, sreg, ir, vr);
      }
      return sreg;
    }
    case ExprKind::ident: {
      if (e->constant) return lower_expr(e->constant->expr);
      int64_t r = lookup(e->text);
      if (r < 0) { ok = false; return -1; }
      return r;
    }
    case ExprKind::unary: {
      if (e->op == Tok::plus) return lower_expr(e->lhs);
      int64_t ra = lower_expr(e->lhs);
      int64_t dst = new_reg(tag);
      if (e->op == Tok::bang && !e->trunc) {
        emit_ins(COAX_CTIR_Op_BOOL_NOT, COAX_CTIR_TypeTag_BOOL, dst, ra);
        return dst;
      }
      if (e->op == Tok::minus) {
        coax_t_CTIR_Op uop = CTIR_type_is_float(tag) ? COAX_CTIR_Op_FNEG
          : (wrapping_mode ? COAX_CTIR_Op_NEG_WRAP : COAX_CTIR_Op_NEG_CHK);
        emit_ins(uop, tag, dst, ra);
        return dst;
      }
      ok = false;
      return -1;
    }
    case ExprKind::binary: {
      if (e->op == Tok::andand) {
        int64_t ra = lower_expr(e->lhs);
        int64_t dst = new_reg(COAX_CTIR_TypeTag_BOOL);
        int64_t br_c = emit_ins(COAX_CTIR_Op_BR_COND, COAX_CTIR_TypeTag_VOID, -1, ra);
        int64_t rhs_pc = CTIR_cur_pc(arena->bld);
        int64_t rb = lower_expr(e->rhs);
        emit_ins(COAX_CTIR_Op_MOV, COAX_CTIR_TypeTag_BOOL, dst, rb);
        int64_t br_end = emit_ins(COAX_CTIR_Op_BR, COAX_CTIR_TypeTag_VOID, -1);
        int64_t f_pc = CTIR_cur_pc(arena->bld);
        emit_ins(COAX_CTIR_Op_CONST_BOOL, COAX_CTIR_TypeTag_BOOL, dst, -1, -1, -1, 0);
        int64_t join_pc = CTIR_cur_pc(arena->bld);
        CTIR_patch_br_cond(arena->bld, br_c, rhs_pc, f_pc);
        CTIR_patch_br(arena->bld, br_end, join_pc);
        return dst;
      }
      if (e->op == Tok::oror) {
        int64_t ra = lower_expr(e->lhs);
        int64_t dst = new_reg(COAX_CTIR_TypeTag_BOOL);
        int64_t br_c = emit_ins(COAX_CTIR_Op_BR_COND, COAX_CTIR_TypeTag_VOID, -1, ra);
        int64_t t_pc = CTIR_cur_pc(arena->bld);
        emit_ins(COAX_CTIR_Op_CONST_BOOL, COAX_CTIR_TypeTag_BOOL, dst, -1, -1, -1, 1);
        int64_t br_end = emit_ins(COAX_CTIR_Op_BR, COAX_CTIR_TypeTag_VOID, -1);
        int64_t rhs_pc = CTIR_cur_pc(arena->bld);
        int64_t rb = lower_expr(e->rhs);
        emit_ins(COAX_CTIR_Op_MOV, COAX_CTIR_TypeTag_BOOL, dst, rb);
        int64_t join_pc = CTIR_cur_pc(arena->bld);
        CTIR_patch_br_cond(arena->bld, br_c, t_pc, rhs_pc);
        CTIR_patch_br(arena->bld, br_end, join_pc);
        return dst;
      }
      int64_t ra = lower_expr(e->lhs);
      int64_t rb = lower_expr(e->rhs);
      return lower_binary_op(e->op, e->type, e->lhs->type, ra, rb);
    }
    case ExprKind::ifx: {
      int64_t rc = lower_expr(e->lhs);
      int64_t dst = new_reg(tag);
      int64_t br_c = emit_ins(COAX_CTIR_Op_BR_COND, COAX_CTIR_TypeTag_VOID, -1, rc);
      int64_t t_pc = CTIR_cur_pc(arena->bld);
      int64_t rt = lower_expr(e->rhs);
      emit_ins(COAX_CTIR_Op_MOV, tag, dst, rt);
      int64_t br_e = emit_ins(COAX_CTIR_Op_BR, COAX_CTIR_TypeTag_VOID, -1);
      int64_t f_pc = CTIR_cur_pc(arena->bld);
      int64_t rf = lower_expr(e->third);
      emit_ins(COAX_CTIR_Op_MOV, tag, dst, rf);
      int64_t j_pc = CTIR_cur_pc(arena->bld);
      CTIR_patch_br_cond(arena->bld, br_c, t_pc, f_pc);
      CTIR_patch_br(arena->bld, br_e, j_pc);
      return dst;
    }
    case ExprKind::cast: {
      coax_t_CTIR_TypeTag stag = COAX_CTIR_TypeTag_INVALID;
      if (!type_to_ctir(e->lhs->type, &stag)) { ok = false; return -1; }
      int64_t ra = lower_expr(e->lhs);
      if (stag == tag) return ra;
      if (stag == COAX_CTIR_TypeTag_SLICE && tag == COAX_CTIR_TypeTag_SLICE) return ra;
      if (!CTIR_type_is_number(stag) || !CTIR_type_is_number(tag)) { ok = false; return -1; }
      int64_t dst = new_reg(tag);
      emit_ins(e->trunc ? COAX_CTIR_Op_CAST_TRUNC : COAX_CTIR_Op_CAST_CHK, tag, dst, ra);
      return dst;
    }
    case ExprKind::field: {
      if (str_eq(e->text, "count") && e->lhs) {
        if (e->lhs->type && e->lhs->type->kind == TypeKind::array) {
          int64_t dst = new_reg(COAX_CTIR_TypeTag_S64);
          emit_ins(COAX_CTIR_Op_CONST_INT, COAX_CTIR_TypeTag_S64, dst, -1, -1, -1, (uint64_t)e->lhs->type->length);
          return dst;
        }
        int64_t rs = lower_expr(e->lhs);
        int64_t dst = new_reg(COAX_CTIR_TypeTag_S64);
        emit_ins(COAX_CTIR_Op_SLICE_LEN, COAX_CTIR_TypeTag_S64, dst, rs);
        return dst;
      }
      ok = false;
      return -1;
    }
    case ExprKind::index: {
      int64_t rs = lower_expr(e->lhs);
      int64_t ri = lower_expr(e->rhs);
      int64_t dst = new_reg(tag);
      emit_ins(COAX_CTIR_Op_SLICE_LOAD, tag, dst, rs, ri);
      return dst;
    }
    case ExprKind::slice: {
      int64_t rs = lower_expr(e->lhs);
      if (!e->rhs && !e->third) return rs;
      int64_t rlo = e->rhs ? lower_expr(e->rhs) : -1;
      if (!e->rhs) {
        rlo = new_reg(COAX_CTIR_TypeTag_S64);
        emit_ins(COAX_CTIR_Op_CONST_INT, COAX_CTIR_TypeTag_S64, rlo, -1, -1, -1, 0);
      }
      int64_t rhi = e->third ? lower_expr(e->third) : -1;
      if (!e->third) {
        rhi = new_reg(COAX_CTIR_TypeTag_S64);
        emit_ins(COAX_CTIR_Op_SLICE_LEN, COAX_CTIR_TypeTag_S64, rhi, rs);
      }
      int64_t dst = new_reg(COAX_CTIR_TypeTag_SLICE);
      emit_ins(COAX_CTIR_Op_SLICE_SUB, COAX_CTIR_TypeTag_SLICE, dst, rs, rlo, rhi);
      return dst;
    }
    case ExprKind::call: {
      if (e->byte_intrinsic == ByteIntrinsic::add_wrap || e->byte_intrinsic == ByteIntrinsic::sub_wrap || e->byte_intrinsic == ByteIntrinsic::mul_wrap) {
        int64_t ra = lower_expr(e->args[0]);
        int64_t rb = lower_expr(e->args[1]);
        int64_t dst = new_reg(tag);
        coax_t_CTIR_Op op = e->byte_intrinsic == ByteIntrinsic::add_wrap ? COAX_CTIR_Op_ADD_WRAP
                          : e->byte_intrinsic == ByteIntrinsic::sub_wrap ? COAX_CTIR_Op_SUB_WRAP : COAX_CTIR_Op_MUL_WRAP;
        emit_ins(op, tag, dst, ra, rb);
        return dst;
      }
      if (e->byte_intrinsic == ByteIntrinsic::rotl || e->byte_intrinsic == ByteIntrinsic::rotr) {
        int64_t rx = lower_expr(e->args[0]);
        int64_t rn = lower_expr(e->args[1]);
        uint32_t w = CTIR_type_bits(tag);
        int64_t mw = new_reg(tag), m1 = new_reg(tag), sh = new_reg(tag), csh = new_reg(tag);
        int64_t rn_w = rn;
        coax_t_CTIR_TypeTag ntag = COAX_CTIR_TypeTag_INVALID;
        type_to_ctir(e->args[1]->type, &ntag);
        if (ntag != tag) {
          rn_w = new_reg(tag);
          emit_ins(COAX_CTIR_Op_CAST_TRUNC, tag, rn_w, rn);
        }
        emit_ins(COAX_CTIR_Op_CONST_INT, tag, m1, -1, -1, -1, w - 1);
        emit_ins(COAX_CTIR_Op_BIT_AND, tag, sh, rn_w, m1);
        emit_ins(COAX_CTIR_Op_CONST_INT, tag, mw, -1, -1, -1, w);
        int64_t diff = new_reg(tag);
        emit_ins(COAX_CTIR_Op_SUB_WRAP, tag, diff, mw, sh);
        emit_ins(COAX_CTIR_Op_BIT_AND, tag, csh, diff, m1);
        int64_t p1 = new_reg(tag), p2 = new_reg(tag), dst = new_reg(tag);
        if (e->byte_intrinsic == ByteIntrinsic::rotl) {
          emit_ins(COAX_CTIR_Op_SHL, tag, p1, rx, sh);
          emit_ins(COAX_CTIR_Op_SHR, tag, p2, rx, csh);
        } else {
          emit_ins(COAX_CTIR_Op_SHR, tag, p1, rx, sh);
          emit_ins(COAX_CTIR_Op_SHL, tag, p2, rx, csh);
        }
        emit_ins(COAX_CTIR_Op_BIT_OR, tag, dst, p1, p2);
        return dst;
      }
      if (e->proc && !e->proc->foreign && e->proc->body) {
        std::vector<int64_t> arg_regs;
        arg_regs.reserve((size_t)e->args.count);
        for (const Expr *a : e->args) arg_regs.push_back(lower_expr(a));
        if (unroll_loops && inline_depth < 6) {
          // Inline acyclic call for single-procedure TV DAG construction!
          auto saved_locals = locals;
          auto saved_defers = defers;
          auto saved_loops = loops;
          auto saved_ret = cur_ret_tag;
          bool saved_im = inline_mode;
          int64_t saved_ir = inline_ret_reg;
          auto saved_exits = inline_exit_pcs;

          locals.clear();
          defers.clear();
          loops.clear();
          coax_t_CTIR_TypeTag rtag = COAX_CTIR_TypeTag_VOID;
          type_to_ctir(e->proc->ret, &rtag);
          cur_ret_tag = rtag;
          inline_mode = true;
          inline_ret_reg = (rtag == COAX_CTIR_TypeTag_VOID) ? -1 : new_reg(rtag);
          inline_exit_pcs.clear();
          inline_depth++;

          for (int32_t pi = 0; pi < e->proc->params.count; ++pi) {
            coax_t_CTIR_TypeTag ptag = COAX_CTIR_TypeTag_VOID;
            type_to_ctir(e->proc->params[pi].type, &ptag);
            int64_t pr = new_reg(ptag);
            emit_ins(COAX_CTIR_Op_MOV, ptag, pr, arg_regs[(size_t)pi]);
            locals.push_back({to_std(e->proc->params[pi].name), pr});
          }
          lower_stmt(e->proc->body);
          emit_defers_from(0);
          int64_t end_pc = CTIR_cur_pc(arena->bld);
          for (int64_t epc : inline_exit_pcs) CTIR_patch_br(arena->bld, epc, end_pc);

          int64_t res_reg = inline_ret_reg;
          inline_depth--;
          locals = std::move(saved_locals);
          defers = std::move(saved_defers);
          loops = std::move(saved_loops);
          cur_ret_tag = saved_ret;
          inline_mode = saved_im;
          inline_ret_reg = saved_ir;
          inline_exit_pcs = std::move(saved_exits);
          return res_reg;
        }
        auto it = proc_ids.find(e->proc);
        if (it == proc_ids.end()) { ok = false; return -1; }
        int64_t dst = (tag == COAX_CTIR_TypeTag_VOID) ? -1 : new_reg(tag);
        if (CTIR_emit_call(arena->bld, it->second, tag, dst, {arg_regs.data(), (int64_t)arg_regs.size()}) < 0) ok = false;
        return dst;
      }
      ok = false;
      return -1;
    }
    default:
      break;
  }
  ok = false;
  return -1;
}

static Tok assign_bin_tok(Tok op) {
  switch (op) {
    case Tok::plus_equal: return Tok::plus;
    case Tok::minus_equal: return Tok::minus;
    case Tok::star_equal: return Tok::star;
    case Tok::slash_equal: return Tok::slash;
    case Tok::percent_equal: return Tok::percent;
    case Tok::amp_equal: return Tok::amp;
    case Tok::pipe_equal: return Tok::pipe;
    case Tok::caret_equal: return Tok::caret;
    case Tok::shl_equal: return Tok::shl;
    case Tok::shr_equal: return Tok::shr;
    default: return Tok::eof;
  }
}

void CtirLowerCtx::lower_stmt(const Stmt *s) {
  if (!s || !ok) return;
  switch (s->kind) {
    case StmtKind::block: {
      size_t l_floor = locals.size();
      size_t d_floor = defers.size();
      for (const Stmt *c : s->body) {
        if (!ok) break;
        lower_stmt(c);
      }
      emit_defers_from(d_floor);
      defers.resize(d_floor);
      locals.resize(l_floor);
      return;
    }
    case StmtKind::defer:
      defers.push_back(s->then_);
      return;
    case StmtKind::expr:
      (void)lower_expr(s->expr);
      return;
    case StmtKind::var: {
      if (s->type && s->type->kind == TypeKind::array) {
        coax_t_CTIR_TypeTag etag = COAX_CTIR_TypeTag_INVALID;
        if (unroll_loops || !type_to_ctir(s->type->elem, &etag) || !CTIR_type_is_scalar(etag) || s->type->length > 65536) {
          ok = false;
          return;
        }
        int64_t mid = CTIR_alloc_mem(arena->bld, etag, s->type->length, false);
        if (mid < 0) { ok = false; return; }
        int64_t sreg = new_reg(COAX_CTIR_TypeTag_SLICE);
        emit_ins(COAX_CTIR_Op_SLICE_MAKE, COAX_CTIR_TypeTag_SLICE, sreg, mid);
        if (s->expr && s->expr->kind == ExprKind::array_lit) {
          for (int32_t i = 0; i < s->expr->args.count && ok; ++i) {
            int64_t vr = lower_expr(s->expr->args[i]);
            int64_t ir = new_reg(COAX_CTIR_TypeTag_S64);
            emit_ins(COAX_CTIR_Op_CONST_INT, COAX_CTIR_TypeTag_S64, ir, -1, -1, -1, (uint64_t)i);
            emit_ins(COAX_CTIR_Op_SLICE_STORE, COAX_CTIR_TypeTag_VOID, -1, sreg, ir, vr);
          }
        } else if (s->expr) {
          ok = false;
          return;
        }
        locals.push_back({to_std(s->name), sreg});
        return;
      }
      coax_t_CTIR_TypeTag vtag = COAX_CTIR_TypeTag_INVALID;
      if (!type_to_ctir(s->type, &vtag)) { ok = false; return; }
      int64_t r = new_reg(vtag);
      if (s->expr) {
        int64_t rv = lower_expr(s->expr);
        emit_ins(COAX_CTIR_Op_MOV, vtag, r, rv);
      } else if (vtag == COAX_CTIR_TypeTag_BOOL) {
        emit_ins(COAX_CTIR_Op_CONST_BOOL, vtag, r, -1, -1, -1, 0);
      } else if (CTIR_type_is_float(vtag)) {
        emit_ins(COAX_CTIR_Op_CONST_F64, vtag, r, -1, -1, -1, 0);
      } else if (CTIR_type_is_int(vtag)) {
        emit_ins(COAX_CTIR_Op_CONST_INT, vtag, r, -1, -1, -1, 0);
      } else {
        ok = false;
        return;
      }
      locals.push_back({to_std(s->name), r});
      return;
    }
    case StmtKind::assign: {
      if (s->target->kind == ExprKind::ident) {
        int64_t r = lookup(s->target->text);
        coax_t_CTIR_TypeTag ttag = COAX_CTIR_TypeTag_INVALID;
        if (r < 0 || !type_to_ctir(s->target->type, &ttag)) { ok = false; return; }
        int64_t rhs = lower_expr(s->expr);
        if (s->op == Tok::equal) {
          emit_ins(COAX_CTIR_Op_MOV, ttag, r, rhs);
        } else {
          Tok bop = assign_bin_tok(s->op);
          int64_t res = lower_binary_op(bop, s->target->type, s->target->type, r, rhs);
          emit_ins(COAX_CTIR_Op_MOV, ttag, r, res);
        }
        return;
      }
      if (s->target->kind == ExprKind::index) {
        int64_t rs = lower_expr(s->target->lhs);
        int64_t ri = lower_expr(s->target->rhs);
        coax_t_CTIR_TypeTag etag = COAX_CTIR_TypeTag_INVALID;
        if (!type_to_ctir(s->target->type, &etag)) { ok = false; return; }
        if (s->op == Tok::equal) {
          int64_t rv = lower_expr(s->expr);
          emit_ins(COAX_CTIR_Op_SLICE_STORE, COAX_CTIR_TypeTag_VOID, -1, rs, ri, rv);
        } else {
          int64_t cur = new_reg(etag);
          emit_ins(COAX_CTIR_Op_SLICE_LOAD, etag, cur, rs, ri);
          int64_t rhs = lower_expr(s->expr);
          int64_t nxt = lower_binary_op(assign_bin_tok(s->op), s->target->type, s->target->type, cur, rhs);
          emit_ins(COAX_CTIR_Op_SLICE_STORE, COAX_CTIR_TypeTag_VOID, -1, rs, ri, nxt);
        }
        return;
      }
      ok = false;
      return;
    }
    case StmtKind::if_: {
      int64_t rc = lower_expr(s->expr);
      int64_t br_c = emit_ins(COAX_CTIR_Op_BR_COND, COAX_CTIR_TypeTag_VOID, -1, rc);
      int64_t t_pc = CTIR_cur_pc(arena->bld);
      lower_stmt(s->then_);
      if (s->else_) {
        int64_t br_e = emit_ins(COAX_CTIR_Op_BR, COAX_CTIR_TypeTag_VOID, -1);
        int64_t f_pc = CTIR_cur_pc(arena->bld);
        lower_stmt(s->else_);
        int64_t j_pc = CTIR_cur_pc(arena->bld);
        CTIR_patch_br_cond(arena->bld, br_c, t_pc, f_pc);
        CTIR_patch_br(arena->bld, br_e, j_pc);
      } else {
        int64_t j_pc = CTIR_cur_pc(arena->bld);
        CTIR_patch_br_cond(arena->bld, br_c, t_pc, j_pc);
      }
      return;
    }
    case StmtKind::assert_: {
      int64_t rc = lower_expr(s->expr);
      emit_ins(COAX_CTIR_Op_ASSERT, COAX_CTIR_TypeTag_VOID, -1, rc);
      return;
    }
    case StmtKind::transaction_: {
      if (unroll_loops) { ok = false; return; }
      emit_ins(COAX_CTIR_Op_TX_BEGIN, COAX_CTIR_TypeTag_VOID, -1);
      tx_depth++;
      lower_stmt(s->then_);
      tx_depth--;
      emit_ins(COAX_CTIR_Op_TX_COMMIT, COAX_CTIR_TypeTag_VOID, -1);
      return;
    }
    case StmtKind::ret: {
      int64_t rv = s->expr ? lower_expr(s->expr) : -1;
      emit_defers_from(0);
      if (inline_mode) {
        if (rv >= 0 && inline_ret_reg >= 0) emit_ins(COAX_CTIR_Op_MOV, cur_ret_tag, inline_ret_reg, rv);
        inline_exit_pcs.push_back(emit_ins(COAX_CTIR_Op_BR, COAX_CTIR_TypeTag_VOID, -1));
        return;
      }
      for (int64_t d = 0; d < tx_depth; ++d) emit_ins(COAX_CTIR_Op_TX_COMMIT, COAX_CTIR_TypeTag_VOID, -1);
      emit_ins(COAX_CTIR_Op_RET, COAX_CTIR_TypeTag_VOID, -1, rv);
      return;
    }
    default:
      break;
  }
  // Loops & break/continue handled in lower_loop_stmt:
  if (s->kind == StmtKind::while_ || s->kind == StmtKind::for_range || s->kind == StmtKind::for_each ||
      s->kind == StmtKind::break_ || s->kind == StmtKind::continue_) {
    // Dispatched below
    goto handle_loops;
  }
  ok = false;
  return;
handle_loops:;
  if (s->kind == StmtKind::break_) {
    if (loops.empty() || unroll_loops) { ok = false; return; }
    emit_defers_from(loops.back().defer_floor);
    loops.back().break_pcs.push_back(emit_ins(COAX_CTIR_Op_BR, COAX_CTIR_TypeTag_VOID, -1));
    return;
  }
  if (s->kind == StmtKind::continue_) {
    if (loops.empty() || unroll_loops) { ok = false; return; }
    emit_defers_from(loops.back().defer_floor);
    loops.back().continue_pcs.push_back(emit_ins(COAX_CTIR_Op_BR, COAX_CTIR_TypeTag_VOID, -1));
    return;
  }
  if (s->kind == StmtKind::while_) {
    if (unroll_loops) { ok = false; return; }
    int64_t hdr_pc = CTIR_cur_pc(arena->bld);
    int64_t rc = lower_expr(s->expr);
    int64_t br_c = emit_ins(COAX_CTIR_Op_BR_COND, COAX_CTIR_TypeTag_VOID, -1, rc);
    int64_t body_pc = CTIR_cur_pc(arena->bld);
    loops.push_back(LoopFixup{{}, {}, defers.size()});
    lower_stmt(s->then_);
    LoopFixup fx = std::move(loops.back());
    loops.pop_back();
    emit_ins(COAX_CTIR_Op_BR, COAX_CTIR_TypeTag_VOID, -1, -1, hdr_pc);
    int64_t exit_pc = CTIR_cur_pc(arena->bld);
    CTIR_patch_br_cond(arena->bld, br_c, body_pc, exit_pc);
    for (int64_t cpc : fx.continue_pcs) CTIR_patch_br(arena->bld, cpc, hdr_pc);
    for (int64_t bpc : fx.break_pcs) CTIR_patch_br(arena->bld, bpc, exit_pc);
    return;
  }
  if (s->kind == StmtKind::for_range) {
    coax_t_CTIR_TypeTag itag = COAX_CTIR_TypeTag_INVALID;
    if (!type_to_ctir(s->type, &itag)) { ok = false; return; }
    if (unroll_loops) {
      if (!s->expr || !s->expr2 || s->expr->kind != ExprKind::int_lit || s->expr2->kind != ExprKind::int_lit) {
        ok = false;
        return;
      }
      int64_t lo = (int64_t)s->expr->int_value;
      int64_t hi = (int64_t)s->expr2->int_value;
      if (hi < lo || hi - lo > 32) { ok = false; return; }
      size_t l_floor = locals.size();
      int64_t ir = new_reg(itag);
      locals.push_back({to_std(s->name), ir});
      uint64_t mask = CTIR_width_mask(CTIR_type_bits(itag));
      for (int64_t k = lo; k < hi && ok; ++k) {
        emit_ins(COAX_CTIR_Op_CONST_INT, itag, ir, -1, -1, -1, (uint64_t)k & mask);
        lower_stmt(s->then_);
      }
      locals.resize(l_floor);
      return;
    }
    int64_t rlo = lower_expr(s->expr);
    int64_t rhi = lower_expr(s->expr2);
    int64_t ir = new_reg(itag);
    emit_ins(COAX_CTIR_Op_MOV, itag, ir, rlo);
    size_t l_floor = locals.size();
    locals.push_back({to_std(s->name), ir});
    int64_t hdr_pc = CTIR_cur_pc(arena->bld);
    int64_t rc = new_reg(COAX_CTIR_TypeTag_BOOL);
    emit_ins(COAX_CTIR_Op_CMP_LT, COAX_CTIR_TypeTag_BOOL, rc, ir, rhi);
    int64_t br_c = emit_ins(COAX_CTIR_Op_BR_COND, COAX_CTIR_TypeTag_VOID, -1, rc);
    int64_t body_pc = CTIR_cur_pc(arena->bld);
    loops.push_back(LoopFixup{{}, {}, defers.size()});
    lower_stmt(s->then_);
    LoopFixup fx = std::move(loops.back());
    loops.pop_back();
    int64_t step_pc = CTIR_cur_pc(arena->bld);
    int64_t r1 = new_reg(itag);
    emit_ins(COAX_CTIR_Op_CONST_INT, itag, r1, -1, -1, -1, 1);
    emit_ins(COAX_CTIR_Op_ADD_WRAP, itag, ir, ir, r1);
    emit_ins(COAX_CTIR_Op_BR, COAX_CTIR_TypeTag_VOID, -1, -1, hdr_pc);
    int64_t exit_pc = CTIR_cur_pc(arena->bld);
    CTIR_patch_br_cond(arena->bld, br_c, body_pc, exit_pc);
    for (int64_t cpc : fx.continue_pcs) CTIR_patch_br(arena->bld, cpc, step_pc);
    for (int64_t bpc : fx.break_pcs) CTIR_patch_br(arena->bld, bpc, exit_pc);
    locals.resize(l_floor);
    return;
  }
  if (s->kind == StmtKind::for_each) {
    coax_t_CTIR_TypeTag vtag = COAX_CTIR_TypeTag_INVALID;
    if (unroll_loops || !type_to_ctir(s->type, &vtag)) { ok = false; return; }
    int64_t rcoll = lower_expr(s->expr);
    int64_t rlen = new_reg(COAX_CTIR_TypeTag_S64);
    emit_ins(COAX_CTIR_Op_SLICE_LEN, COAX_CTIR_TypeTag_S64, rlen, rcoll);
    int64_t ir = new_reg(COAX_CTIR_TypeTag_S64);
    emit_ins(COAX_CTIR_Op_CONST_INT, COAX_CTIR_TypeTag_S64, ir, -1, -1, -1, 0);
    int64_t vr = new_reg(vtag);
    size_t l_floor = locals.size();
    locals.push_back({to_std(s->name), vr});
    if (s->name2.count > 0) locals.push_back({to_std(s->name2), ir});
    int64_t hdr_pc = CTIR_cur_pc(arena->bld);
    int64_t rc = new_reg(COAX_CTIR_TypeTag_BOOL);
    emit_ins(COAX_CTIR_Op_CMP_LT, COAX_CTIR_TypeTag_BOOL, rc, ir, rlen);
    int64_t br_c = emit_ins(COAX_CTIR_Op_BR_COND, COAX_CTIR_TypeTag_VOID, -1, rc);
    int64_t body_pc = CTIR_cur_pc(arena->bld);
    emit_ins(COAX_CTIR_Op_SLICE_LOAD, vtag, vr, rcoll, ir);
    loops.push_back(LoopFixup{{}, {}, defers.size()});
    lower_stmt(s->then_);
    LoopFixup fx = std::move(loops.back());
    loops.pop_back();
    int64_t step_pc = CTIR_cur_pc(arena->bld);
    int64_t r1 = new_reg(COAX_CTIR_TypeTag_S64);
    emit_ins(COAX_CTIR_Op_CONST_INT, COAX_CTIR_TypeTag_S64, r1, -1, -1, -1, 1);
    emit_ins(COAX_CTIR_Op_ADD_WRAP, COAX_CTIR_TypeTag_S64, ir, ir, r1);
    emit_ins(COAX_CTIR_Op_BR, COAX_CTIR_TypeTag_VOID, -1, -1, hdr_pc);
    int64_t exit_pc = CTIR_cur_pc(arena->bld);
    CTIR_patch_br_cond(arena->bld, br_c, body_pc, exit_pc);
    for (int64_t cpc : fx.continue_pcs) CTIR_patch_br(arena->bld, cpc, step_pc);
    for (int64_t bpc : fx.break_pcs) CTIR_patch_br(arena->bld, bpc, exit_pc);
    locals.resize(l_floor);
    return;
  }
  ok = false;
}

bool CtirLowerCtx::lower_proc_body(const ProcDecl *p) {
  if (!p || !p->body || p->foreign || p->generic) return false;
  coax_t_CTIR_TypeTag rtag = COAX_CTIR_TypeTag_INVALID;
  if (!type_to_ctir(p->ret, &rtag)) return false;
  std::vector<coax_t_CTIR_TypeTag> ptags;
  ptags.reserve((size_t)p->params.count);
  for (const Param &prm : p->params) {
    coax_t_CTIR_TypeTag pt = COAX_CTIR_TypeTag_INVALID;
    if (prm.mode != 0 || !type_to_ctir(prm.type, &pt)) return false;
    ptags.push_back(pt);
  }
  int64_t pid = CTIR_begin_proc(arena->bld, rtag, {ptags.data(), (int64_t)ptags.size()});
  if (pid < 0) return false;
  locals.clear();
  defers.clear();
  loops.clear();
  tx_depth = 0;
  cur_ret_tag = rtag;
  inline_mode = false;
  ok = true;
  for (int32_t i = 0; i < p->params.count; ++i) {
    locals.push_back({to_std(p->params[i].name), (int64_t)i});
  }
  lower_stmt(p->body);
  if (!ok) return false;
  emit_defers_from(0);
  if (rtag == COAX_CTIR_TypeTag_VOID) {
    emit_ins(COAX_CTIR_Op_RET, COAX_CTIR_TypeTag_VOID, -1, -1);
  } else {
    int64_t cur_pc = CTIR_cur_pc(arena->bld);
    if (cur_pc <= 0 || !CTIR_is_terminator(arena->insts[(size_t)(arena->procs[(size_t)pid].inst_start + cur_pc - 1)].op)) {
      emit_ins(COAX_CTIR_Op_TRAP, COAX_CTIR_TypeTag_VOID, -1, -1, -1, -1, (uint64_t)COAX_CTIR_TrapKind_UNREACHABLE);
    }
  }
  if (!CTIR_end_proc(arena->bld)) return false;
  proc_ids[p] = pid;
  return ok;
}

static void fold_unrolled_ctir_consts(BuiltCtirArena *arena, int64_t proc_id) {
  auto &p = arena->procs[(size_t)proc_id];
  for (int64_t pc = 0; pc < p.inst_count; ++pc) {
    const auto &in = arena->insts[(size_t)(p.inst_start + pc)];
    if (in.op == COAX_CTIR_Op_BR || in.op == COAX_CTIR_Op_BR_COND) return; // keep branchy procs untouched
  }
  std::vector<bool> kc((size_t)p.reg_count, false);
  std::vector<uint64_t> kv((size_t)p.reg_count, 0);
  auto sext64 = [](uint64_t v, uint32_t w) -> int64_t {
    uint64_t m = w == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << w) - 1);
    v &= m;
    return (w < 64 && (v & (UINT64_C(1) << (w - 1)))) ? (int64_t)(v | (~UINT64_C(0) << w)) : (int64_t)v;
  };
  for (int64_t pc = 0; pc < p.inst_count; ++pc) {
    auto &in = arena->insts[(size_t)(p.inst_start + pc)];
    uint8_t k = (uint8_t)in.op;
    if (in.dst < 0 || !CTIR_type_is_int(in.type)) continue;
    uint32_t w = CTIR_type_bits(in.type);
    uint64_t mask = CTIR_width_mask(w);
    bool is_s = CTIR_type_is_signed(in.type);
    if (k == 1) { kc[(size_t)in.dst] = true; kv[(size_t)in.dst] = in.imm & mask; continue; }
    if (k == 4 && in.a >= 0 && kc[(size_t)in.a]) {
      in = {COAX_CTIR_Op_CONST_INT, in.type, in.dst, -1, -1, -1, kv[(size_t)in.a] & mask};
      kc[(size_t)in.dst] = true; kv[(size_t)in.dst] = in.imm;
      continue;
    }
    if ((k == 33 || k == 34) && in.a >= 0 && kc[(size_t)in.a]) {
      coax_t_CTIR_TypeTag st = arena->reg_types[(size_t)(p.reg_start + in.a)];
      if (CTIR_type_is_int(st)) {
        uint32_t sw = CTIR_type_bits(st);
        bool ss = CTIR_type_is_signed(st);
        uint64_t raw = kv[(size_t)in.a] & CTIR_width_mask(sw);
        int64_t sv = sext64(raw, sw);
        bool ok_c = (k == 34);
        if (k == 33) {
          int64_t smin = is_s ? (w == 64 ? INT64_MIN : -(INT64_C(1) << (w - 1))) : 0;
          uint64_t umax = is_s ? (w == 64 ? (uint64_t)INT64_MAX : ((UINT64_C(1) << (w - 1)) - 1)) : mask;
          if (ss && is_s) ok_c = (sv >= smin && (sv < 0 || (uint64_t)sv <= umax));
          else if (ss && !is_s) ok_c = (sv >= 0 && (uint64_t)sv <= umax);
          else ok_c = (raw <= umax);
        }
        if (ok_c) {
          uint64_t res = (ss && w > sw) ? ((uint64_t)sv & mask) : (raw & mask);
          in = {COAX_CTIR_Op_CONST_INT, in.type, in.dst, -1, -1, -1, res};
          kc[(size_t)in.dst] = true; kv[(size_t)in.dst] = res;
          continue;
        }
      }
    }
    if ((k == 5 || k == 6 || k == 7 || k == 9 || k == 10 || k == 11) &&
        in.a >= 0 && in.b >= 0 && kc[(size_t)in.a] && kc[(size_t)in.b]) {
      uint64_t a = kv[(size_t)in.a] & mask, b = kv[(size_t)in.b] & mask;
      bool chk = (k <= 7), ovf = false;
      uint64_t res = 0;
      if (is_s) {
        __int128 sa = sext64(a, w), sb = sext64(b, w);
        __int128 sr = (k == 5 || k == 9) ? (sa + sb) : (k == 6 || k == 10) ? (sa - sb) : (sa * sb);
        __int128 smin = w == 64 ? (__int128)INT64_MIN : -((__int128)1 << (w - 1));
        __int128 smax = w == 64 ? (__int128)INT64_MAX : (((__int128)1 << (w - 1)) - 1);
        ovf = (sr < smin || sr > smax);
        res = (uint64_t)(int64_t)(sr & (__int128)mask) & mask;
      } else {
        unsigned __int128 ua = a, ub = b;
        unsigned __int128 ur = (k == 5 || k == 9) ? (ua + ub) : (k == 6 || k == 10) ? (ua - ub) : (ua * ub);
        ovf = (k == 6) ? (a < b) : (ur > mask);
        res = (uint64_t)ur & mask;
      }
      if (!chk || !ovf) {
        in = {COAX_CTIR_Op_CONST_INT, in.type, in.dst, -1, -1, -1, res};
        kc[(size_t)in.dst] = true; kv[(size_t)in.dst] = res;
        continue;
      }
    }
    kc[(size_t)in.dst] = false;
  }
}

static bool lower_proc_closure(const File *file, const ProcDecl *root_proc, bool wrapping, bool unroll_for_tv,
                               BuiltCtirArena *arena, int64_t *root_id_out) {
  arena->init();
  CtirLowerCtx ctx;
  ctx.file = file;
  ctx.arena = arena;
  ctx.wrapping_mode = wrapping;
  ctx.unroll_loops = unroll_for_tv;

  if (unroll_for_tv) {
    if (!ctx.lower_proc_body(root_proc)) return false;
    int64_t pid = ctx.proc_ids[root_proc];
    fold_unrolled_ctir_consts(arena, pid);
    coax_t_CTIR_Module m = arena->module();
    if (!CTIR_validate_module(m).ok) return false;
    *root_id_out = pid;
    return true;
  }

  std::vector<const ProcDecl *> postorder;
  std::set<const ProcDecl *> visiting, visited;
  bool cycle_free = true;
  (void)cycle_free;
  std::function<bool(const ProcDecl *)> collect = [&](const ProcDecl *p) -> bool {
    if (!p || visited.count(p)) return true;
    if (p->foreign || !p->body || p->generic) return false;
    if (!visiting.insert(p).second) return true; // recursion supported via pre-allocated or mutual order if single
    bool sub_ok = true;
    std::function<void(const Expr *)> walk_e = [&](const Expr *e) {
      if (!e || !sub_ok) return;
      if (e->kind == ExprKind::call && e->proc && e->proc != p) {
        if (visiting.count(e->proc)) { sub_ok = false; return; }
        if (!collect(e->proc)) { sub_ok = false; return; }
      }
      if (e->kind == ExprKind::ident && e->constant) walk_e(e->constant->expr);
      walk_e(e->lhs); walk_e(e->rhs); walk_e(e->third);
      for (const Expr *a : e->args) walk_e(a);
    };
    std::function<void(const Stmt *)> walk_s = [&](const Stmt *s) {
      if (!s || !sub_ok) return;
      walk_e(s->expr); walk_e(s->expr2); walk_e(s->target);
      for (const Stmt *c : s->body) walk_s(c);
      walk_s(s->then_); walk_s(s->else_);
    };
    walk_s(p->body);
    visiting.erase(p);
    if (!sub_ok) return false;
    visited.insert(p);
    postorder.push_back(p);
    return true;
  };

  if (!collect(root_proc)) return false;
  for (const ProcDecl *p : postorder) {
    // Allow direct self-recursion by pre-binding proc_ids[p] to current proc_count!
    ctx.proc_ids[p] = arena->state.proc_count;
    if (!ctx.lower_proc_body(p)) return false;
  }
  coax_t_CTIR_Module m = arena->module();
  if (!CTIR_validate_module(m).ok) return false;
  *root_id_out = ctx.proc_ids[root_proc];
  return true;
}

}  // namespace ctir_tv
}  // namespace coax

#include "ctir_parsers.cpp"

namespace coax {
namespace ctir_tv {

static bool emit_compute_spirv_words(const BuiltCtirArena &arena, int64_t proc_id, bool fastmath, std::vector<uint32_t> *w) {
  w->clear();
  const coax_t_CTIR_Proc &p = arena.procs[(size_t)proc_id];
  // SPIR-V ID layout:
  // 1=void, 2=bool, 3..6=u8,u16,u32,u64, 7..10=s8,s16,s32,s64, 11=f32, 12=f64, 13=fn_ty, 14..23=storage ptr types
  auto tag_ty = [](coax_t_CTIR_TypeTag t) -> uint32_t {
    switch (t) {
      case COAX_CTIR_TypeTag_VOID: return 1;
      case COAX_CTIR_TypeTag_BOOL: return 2;
      case COAX_CTIR_TypeTag_U8:   return 3;
      case COAX_CTIR_TypeTag_U16:  return 4;
      case COAX_CTIR_TypeTag_U32:  return 5;
      case COAX_CTIR_TypeTag_U64:  return 6;
      case COAX_CTIR_TypeTag_S8:   return 7;
      case COAX_CTIR_TypeTag_S16:  return 8;
      case COAX_CTIR_TypeTag_S32:  return 9;
      case COAX_CTIR_TypeTag_S64:  return 10;
      case COAX_CTIR_TypeTag_F32:  return 11;
      case COAX_CTIR_TypeTag_F64:  return 12;
      case COAX_CTIR_TypeTag_SLICE:return 6;
      default: return 0;
    }
  };
  auto push_op = [&](uint16_t op, std::initializer_list<uint32_t> args) {
    w->push_back(((uint32_t)(args.size() + 1) << 16) | op);
    for (uint32_t a : args) w->push_back(a);
  };
  if (p.inst_count >= 220) return false;
  w->insert(w->end(), {0x07230203u, 0x00010300u, 0u, 0u, 0u}); // [3] patched with bound at end

  bool has_br = false;
  for (int64_t pc = 0; pc < p.inst_count; ++pc) {
    const auto &ins = arena.insts[(size_t)(p.inst_start + pc)];
    if (ins.op == COAX_CTIR_Op_BR || ins.op == COAX_CTIR_Op_BR_COND) has_br = true;
  }

  uint32_t next_id = 36;
  uint32_t fn_id = next_id++;
  // Pre-scan float ops if fastmath requested so OpDecorate precedes types
  std::vector<uint32_t> inst_res_id((size_t)p.inst_count, 0);
  for (int64_t pc = 0; pc < p.inst_count; ++pc) {
    const auto &ins = arena.insts[(size_t)(p.inst_start + pc)];
    uint8_t k = (uint8_t)ins.op;
    if (fastmath && k >= 23 && k <= 28) {
      uint32_t rid = next_id++;
      inst_res_id[(size_t)pc] = rid;
      push_op(71, {rid, 40, 1});
    }
  }

  push_op(19, {1});
  push_op(20, {2});
  push_op(21, {3, 8, 0}); push_op(21, {4, 16, 0}); push_op(21, {5, 32, 0}); push_op(21, {6, 64, 0});
  push_op(21, {7, 8, 1}); push_op(21, {8, 16, 1}); push_op(21, {9, 32, 1}); push_op(21, {10, 64, 1});
  push_op(22, {11, 32});  push_op(22, {12, 64});
  for (uint32_t et = 3; et <= 12; ++et) push_op(32, {11 + et, 12, et}); // 14..23 = StorageBuffer ptr to 3..12
  for (uint32_t et = 2; et <= 12; ++et) push_op(32, {22 + et, 7, et});  // 24..34 = Function ptr to 2..12
  push_op(33, {13, tag_ty(p.ret_type)});

  // Pre-emit deduplicated constants used in the proc
  std::vector<uint32_t> pc_const_id((size_t)p.inst_count, 0);
  std::map<std::pair<uint32_t, uint64_t>, uint32_t> const_dedup;
  for (int64_t pc = 0; pc < p.inst_count; ++pc) {
    const auto &ins = arena.insts[(size_t)(p.inst_start + pc)];
    uint8_t k = (uint8_t)ins.op;
    if (k >= 1 && k <= 3) {
      uint32_t ty = tag_ty(ins.type);
      auto key = std::make_pair(ty, ins.imm);
      auto it = const_dedup.find(key);
      if (it != const_dedup.end()) { pc_const_id[(size_t)pc] = it->second; continue; }
      uint32_t cid = next_id++;
      const_dedup[key] = cid;
      pc_const_id[(size_t)pc] = cid;
      if (k == 2) push_op(ins.imm ? 41 : 42, {2, cid});
      else if (CTIR_type_bits(ins.type) == 64) push_op(43, {ty, cid, (uint32_t)ins.imm, (uint32_t)(ins.imm >> 32)});
      else push_op(43, {ty, cid, (uint32_t)ins.imm});
    }
  }
  uint32_t c_zero_b = next_id++; push_op(42, {2, c_zero_b});

  push_op(54, {tag_ty(p.ret_type), fn_id, 0, 13});
  std::vector<uint32_t> reg_var((size_t)p.reg_count, 0);
  std::vector<uint32_t> cur_ssa((size_t)p.reg_count, 0);
  std::vector<uint32_t> param_id((size_t)p.param_count, 0);
  for (int64_t r = 0; r < p.param_count; ++r) {
    uint32_t pid = next_id++;
    param_id[(size_t)r] = pid;
    cur_ssa[(size_t)r] = pid;
    push_op(55, {tag_ty(arena.reg_types[(size_t)(p.reg_start + r)]), pid});
  }
  uint32_t entry_lbl = next_id++;
  push_op(248, {entry_lbl});
  if (has_br) {
    for (int64_t r = 0; r < p.reg_count; ++r) {
      coax_t_CTIR_TypeTag rt = arena.reg_types[(size_t)(p.reg_start + r)];
      if (rt == COAX_CTIR_TypeTag_SLICE) continue;
      uint32_t pty = 22 + tag_ty(rt), vid = next_id++;
      push_op(59, {pty, vid, 7});
      reg_var[(size_t)r] = vid;
      if (r < p.param_count) push_op(62, {vid, param_id[(size_t)r]});
    }
  }

  std::map<int64_t, uint32_t> pc_lbl;
  for (int64_t pc = 0; pc < p.inst_count; ++pc) {
    const auto &ins = arena.insts[(size_t)(p.inst_start + pc)];
    if (ins.op == COAX_CTIR_Op_BR && !pc_lbl.count(ins.b)) pc_lbl[ins.b] = next_id++;
    if (ins.op == COAX_CTIR_Op_BR_COND) {
      if (!pc_lbl.count(ins.b)) pc_lbl[ins.b] = next_id++;
      if (!pc_lbl.count(ins.c)) pc_lbl[ins.c] = next_id++;
    }
  }
  auto load_r = [&](int64_t r) -> uint32_t {
    coax_t_CTIR_TypeTag rt = arena.reg_types[(size_t)(p.reg_start + r)];
    if (rt == COAX_CTIR_TypeTag_SLICE) return r < p.param_count ? param_id[(size_t)r] : 0;
    if (!has_br) return cur_ssa[(size_t)r];
    uint32_t id = next_id++;
    push_op(61, {tag_ty(rt), id, reg_var[(size_t)r]});
    return id;
  };
  auto store_r = [&](int64_t r, uint32_t val_id) {
    if (!has_br) cur_ssa[(size_t)r] = val_id;
    else push_op(62, {reg_var[(size_t)r], val_id});
  };
  bool after_term = false;
  for (int64_t pc = 0; pc < p.inst_count; ++pc) {
    if (pc_lbl.count(pc)) {
      if (!after_term) push_op(249, {pc_lbl[pc]});
      push_op(248, {pc_lbl[pc]});
      after_term = false;
    }
    const auto &ins = arena.insts[(size_t)(p.inst_start + pc)];
    uint8_t k = (uint8_t)ins.op;
    uint32_t ty = tag_ty(ins.type);
    bool is_s = CTIR_type_is_signed(ins.type);
    if (ins.op == COAX_CTIR_Op_BR) { push_op(249, {pc_lbl[ins.b]}); after_term = true; continue; }
    if (ins.op == COAX_CTIR_Op_BR_COND) { push_op(250, {load_r(ins.a), pc_lbl[ins.b], pc_lbl[ins.c]}); after_term = true; continue; }
    if (ins.op == COAX_CTIR_Op_RET) {
      if (p.ret_type == COAX_CTIR_TypeTag_VOID) push_op(253, {});
      else push_op(254, {load_r(ins.a)});
      after_term = true;
      continue;
    }
    if (k >= 1 && k <= 3) { store_r(ins.dst, pc_const_id[(size_t)pc]); continue; }
    if (k == 4) { store_r(ins.dst, load_r(ins.a)); continue; }
    if (k == 37) {
      uint32_t ac = next_id++, ld = next_id++;
      push_op(65, {11 + ty, ac, load_r(ins.a), load_r(ins.b)});
      push_op(61, {ty, ld, ac});
      store_r(ins.dst, ld);
      continue;
    }
    if (k == 38) {
      coax_t_CTIR_TypeTag et = arena.reg_types[(size_t)(p.reg_start + ins.c)];
      uint32_t ac = next_id++;
      push_op(65, {11 + tag_ty(et), ac, load_r(ins.a), load_r(ins.b)});
      push_op(62, {ac, load_r(ins.c)});
      continue;
    }
    uint32_t rid = inst_res_id[(size_t)pc] ? inst_res_id[(size_t)pc] : next_id++;
    if (k == 12 || k == 8) push_op(126, {ty, rid, load_r(ins.a)});
    else if (k == 20) push_op(200, {ty, rid, load_r(ins.a)});
    else if (k == 21) push_op(168, {ty, rid, load_r(ins.a)});
    else if (k == 27) push_op(127, {ty, rid, load_r(ins.a)});
    else if (k == 33 || k == 34) {
      coax_t_CTIR_TypeTag st = arena.reg_types[(size_t)(p.reg_start + ins.a)];
      uint16_t cop = CTIR_type_bits(ins.type) == CTIR_type_bits(st) ? 124 : (CTIR_type_is_signed(st) && CTIR_type_bits(ins.type) > CTIR_type_bits(st) ? 114 : 113);
      push_op(cop, {ty, rid, load_r(ins.a)});
    } else if (k == 22) {
      push_op(169, {ty, rid, load_r(ins.a), load_r(ins.b), load_r(ins.c)});
    } else {
      uint16_t sop = 0;
      if (k == 5 || k == 9) sop = 128;
      else if (k == 6 || k == 10) sop = 130;
      else if (k == 7 || k == 11) sop = 132;
      else if (k == 13) sop = is_s ? 135 : 134;
      else if (k == 14) sop = is_s ? 139 : 137;
      else if (k == 15) sop = 196;
      else if (k == 16) sop = is_s ? 195 : 194;
      else if (k == 17) sop = ins.type == COAX_CTIR_TypeTag_BOOL ? 167 : 199;
      else if (k == 18) sop = ins.type == COAX_CTIR_TypeTag_BOOL ? 166 : 197;
      else if (k == 19) sop = 198;
      else if (k >= 23 && k <= 26) sop = k == 23 ? 129 : k == 24 ? 131 : k == 25 ? 133 : 136;
      else if (k == 28) sop = ins.imm == 0 ? 180 : ins.imm == 1 ? 183 : ins.imm == 2 ? 184 : ins.imm == 3 ? 188 : ins.imm == 4 ? 186 : 190;
      else if (k >= 29 && k <= 32) {
        coax_t_CTIR_TypeTag ta = arena.reg_types[(size_t)(p.reg_start + ins.a)];
        bool sa = CTIR_type_is_signed(ta);
        sop = k == 29 ? (ta == COAX_CTIR_TypeTag_BOOL ? 164 : 170)
            : k == 30 ? (ta == COAX_CTIR_TypeTag_BOOL ? 165 : 171)
            : k == 31 ? (sa ? 177 : 176) : (sa ? 179 : 178);
      } else return false;
      uint32_t ra_id = load_r(ins.a), rb_id = load_r(ins.b);
      if (k == 15 || k == 16) {
        coax_t_CTIR_TypeTag tb_tag = arena.reg_types[(size_t)(p.reg_start + ins.b)];
        if (CTIR_type_bits(tb_tag) != CTIR_type_bits(ins.type)) {
          uint32_t conv_id = next_id++;
          uint32_t uty = CTIR_type_bits(ins.type) == 8 ? 3 : CTIR_type_bits(ins.type) == 16 ? 4 : CTIR_type_bits(ins.type) == 32 ? 5 : 6;
          push_op(113, {uty, conv_id, rb_id});
          rb_id = conv_id;
        }
      }
      push_op(sop, {ty, rid, ra_id, rb_id});
    }
    store_r(ins.dst, rid);
  }
  push_op(56, {});
  if (next_id > 256) return false;
  (*w)[3] = next_id;
  (void)c_zero_b;
  return true;
}

static bool run_cmd_capture(const std::vector<std::string> &args, const std::string &in_path, std::string *out_text) {
  std::string out_path = in_path + ".cap";
  std::vector<char *> argv;
  for (const std::string &a : args) argv.push_back((char *)a.c_str());
  argv.push_back(nullptr);
  posix_spawn_file_actions_t fa;
  posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_addopen(&fa, STDOUT_FILENO, out_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
  posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
  pid_t pid = 0;
  int err = posix_spawnp(&pid, argv[0], &fa, nullptr, argv.data(), environ);
  posix_spawn_file_actions_destroy(&fa);
  if (err != 0) { unlink(out_path.c_str()); return false; }
  int status = 0;
  while (waitpid(pid, &status, 0) < 0) { if (errno != EINTR) { unlink(out_path.c_str()); return false; } }
  bool ok = WIFEXITED(status) && WEXITSTATUS(status) == 0 && read_record(out_path, out_text);
  unlink(out_path.c_str());
  return ok;
}

static std::string find_clang_bin() {
  if (const char *env = getenv("COAX_TV_CLANG")) { if (*env) return env; }
  if (const char *env = getenv("COAX_CC")) {
    std::string s(env);
    if (s.find("clang") != std::string::npos) return s;
  }
#if defined(__APPLE__)
  if (access("/usr/bin/clang", X_OK) == 0) return "/usr/bin/clang";
#endif
  if (access("/opt/homebrew/opt/llvm/bin/clang", X_OK) == 0) return "/opt/homebrew/opt/llvm/bin/clang";
  if (access("/usr/bin/clang", X_OK) == 0) return "/usr/bin/clang";
  return "clang";
}

// Replace static coax_trap definition with an extern _Noreturn prototype and make
// the target symbol externally visible so Clang -O2 preserves trap strings and function body.
static std::string prepare_c_for_target_asm(std::string c_src, const std::string &fn_sym) {
  size_t tp = c_src.find("static void coax_trap(");
  if (tp == std::string::npos) tp = c_src.find("static _Noreturn void coax_trap(");
  if (tp != std::string::npos) {
    size_t bo = c_src.find('{', tp);
    if (bo != std::string::npos) {
      int depth = 0;
      size_t br = std::string::npos;
      for (size_t i = bo; i < c_src.size(); ++i) {
        if (c_src[i] == '{') ++depth;
        else if (c_src[i] == '}' && --depth == 0) { br = i; break; }
      }
      if (br != std::string::npos) {
        c_src.replace(tp, br - tp + 1, "extern _Noreturn void coax_trap(const char *what, int32_t line);");
      }
    }
  }
  std::string needle = " " + fn_sym + "(";
  size_t pos = 0;
  while ((pos = c_src.find(needle, pos)) != std::string::npos) {
    size_t ls = c_src.rfind('\n', pos);
    size_t line_start = ls == std::string::npos ? 0 : ls + 1;
    if (c_src.compare(line_start, 7, "static ") == 0) {
      c_src.erase(line_start, 7);
    } else {
      pos += needle.size();
    }
  }
  return c_src;
}

static bool emit_ptx_from_ctir(const BuiltCtirArena &arena, int64_t proc_id, const ProcDecl *proc,
                               bool fastmath, std::string *ptx_out) {
  const coax_t_CTIR_Proc &p = arena.procs[(size_t)proc_id];
  auto ptx_ty = [](coax_t_CTIR_TypeTag t) -> const char * {
    switch (t) {
      case COAX_CTIR_TypeTag_BOOL: return ".pred";
      case COAX_CTIR_TypeTag_U8:   return ".u8";
      case COAX_CTIR_TypeTag_S8:   return ".s8";
      case COAX_CTIR_TypeTag_U16:  return ".u16";
      case COAX_CTIR_TypeTag_S16:  return ".s16";
      case COAX_CTIR_TypeTag_U32:  return ".u32";
      case COAX_CTIR_TypeTag_S32:  return ".s32";
      case COAX_CTIR_TypeTag_U64:
      case COAX_CTIR_TypeTag_SLICE:return ".u64";
      case COAX_CTIR_TypeTag_S64:  return ".s64";
      case COAX_CTIR_TypeTag_F32:  return ".f32";
      case COAX_CTIR_TypeTag_F64:  return ".f64";
      default: return ".u32";
    }
  };
  auto bits_ty = [](uint32_t w) -> const char * {
    return w == 1 ? ".pred" : w == 8 ? ".b8" : w == 16 ? ".b16" : w == 32 ? ".b32" : ".b64";
  };
  std::ostringstream out;
  std::string fn = to_std(proc->name);
  out << ".version 7.0\n.target sm_80\n.address_size 64\n\n.visible .entry " << fn << "(\n";
  bool first_p = true;
  if (p.ret_type != COAX_CTIR_TypeTag_VOID) {
    out << "  .param .u64 p_ret_out";
    first_p = false;
  }
  for (int64_t r = 0; r < p.param_count; ++r) {
    if (!first_p) out << ",\n";
    first_p = false;
    coax_t_CTIR_TypeTag rt = arena.reg_types[(size_t)(p.reg_start + r)];
    out << "  .param " << (rt == COAX_CTIR_TypeTag_BOOL ? ".u8" : ptx_ty(rt)) << " p_arg_" << r;
  }
  out << "\n)\n{\n";
  // Emit PTX dp4a fast-path for cu_dp4a!
  if (fn == "cu_dp4a" && p.param_count == 3 && p.ret_type == COAX_CTIR_TypeTag_S32) {
    out << "  .reg .b64 %rd_ret;\n  .reg .b32 %r0, %r1, %r2, %r3;\n"
        << "  ld.param.u64 %rd_ret, [p_ret_out];\n"
        << "  ld.param.u32 %r0, [p_arg_0];\n  ld.param.u32 %r1, [p_arg_1];\n  ld.param.s32 %r2, [p_arg_2];\n"
        << "  dp4a.s32.s32 %r3, %r0, %r1, %r2;\n"
        << "  st.global.s32 [%rd_ret], %r3;\n  ret;\n}\n";
    *ptx_out = out.str();
    return true;
  }
  out << "  .reg .b64 %rd_ret, %rd_tmp, %rd_addr;\n  .reg .pred %ptmp;\n";
  for (int64_t r = 0; r < p.reg_count; ++r) {
    coax_t_CTIR_TypeTag rt = arena.reg_types[(size_t)(p.reg_start + r)];
    out << "  .reg " << bits_ty(rt == COAX_CTIR_TypeTag_SLICE ? 64 : CTIR_type_bits(rt)) << " %vr" << r << ";\n";
  }
  if (p.ret_type != COAX_CTIR_TypeTag_VOID) out << "  ld.param.u64 %rd_ret, [p_ret_out];\n";
  for (int64_t r = 0; r < p.param_count; ++r) {
    coax_t_CTIR_TypeTag rt = arena.reg_types[(size_t)(p.reg_start + r)];
    if (rt == COAX_CTIR_TypeTag_BOOL) {
      out << "  .reg .b16 %pb" << r << ";\n  ld.param.u8 %pb" << r << ", [p_arg_" << r << "];\n"
          << "  setp.ne.u16 %vr" << r << ", %pb" << r << ", 0;\n";
    } else {
      out << "  ld.param" << ptx_ty(rt) << " %vr" << r << ", [p_arg_" << r << "];\n";
    }
  }
  for (int64_t pc = 0; pc < p.inst_count; ++pc) {
    out << "L_PC_" << pc << ":\n";
    const auto &ins = arena.insts[(size_t)(p.inst_start + pc)];
    uint8_t k = (uint8_t)ins.op;
    const char *ty = ptx_ty(ins.type);
    uint32_t w = CTIR_type_bits(ins.type);
    const char *bty = bits_ty(w);
    const char *fm_sfx = (fastmath && ins.type == COAX_CTIR_TypeTag_F32) ? ".ftz.f32" : ty;
    if (ins.op == COAX_CTIR_Op_BR) { out << "  bra L_PC_" << ins.b << ";\n"; continue; }
    if (ins.op == COAX_CTIR_Op_BR_COND) {
      out << "  @%vr" << ins.a << " bra L_PC_" << ins.b << ";\n  bra L_PC_" << ins.c << ";\n";
      continue;
    }
    if (ins.op == COAX_CTIR_Op_RET) {
      if (p.ret_type != COAX_CTIR_TypeTag_VOID) out << "  st.global" << ptx_ty(p.ret_type) << " [%rd_ret], %vr" << ins.a << ";\n";
      out << "  ret;\n";
      continue;
    }
    if (ins.op == COAX_CTIR_Op_TRAP) { out << "  trap " << ins.imm << ";\n"; continue; }
    if (ins.op == COAX_CTIR_Op_ASSERT) { out << "  @!%vr" << ins.a << " trap 1;\n"; continue; }
    if (k >= 1 && k <= 3) {
      if (k == 2) out << "  setp.ne.u32 %vr" << ins.dst << ", " << (ins.imm ? 1 : 0) << ", 0;\n";
      else if (k == 3 && w == 32) { char hb[32]; snprintf(hb, sizeof hb, "0f%08x", (uint32_t)ins.imm); out << "  mov.f32 %vr" << ins.dst << ", " << hb << ";\n"; }
      else if (k == 3 && w == 64) { char hb[32]; snprintf(hb, sizeof hb, "0d%016llx", (unsigned long long)ins.imm); out << "  mov.f64 %vr" << ins.dst << ", " << hb << ";\n"; }
      else out << "  mov" << bty << " %vr" << ins.dst << ", " << ins.imm << ";\n";
      continue;
    }
    if (k == 4) { out << "  mov" << bty << " %vr" << ins.dst << ", %vr" << ins.a << ";\n"; continue; }
    if (k == 9) { out << "  add" << ty << " %vr" << ins.dst << ", %vr" << ins.a << ", %vr" << ins.b << ";\n"; continue; }
    if (k == 10) { out << "  sub" << ty << " %vr" << ins.dst << ", %vr" << ins.a << ", %vr" << ins.b << ";\n"; continue; }
    if (k == 11) { out << "  mul.lo" << ty << " %vr" << ins.dst << ", %vr" << ins.a << ", %vr" << ins.b << ";\n"; continue; }
    if (k == 12) { out << "  neg.s" << w << " %vr" << ins.dst << ", %vr" << ins.a << ";\n"; continue; }
    if (k == 5 || k == 6) {
      bool is_s = CTIR_type_is_signed(ins.type);
      const char *m = k == 5 ? "add" : "sub";
      int tk = k == 5 ? 2 : 3;
      if (!is_s) {
        if (k == 6) {
          out << "  setp.lo.u" << w << " %ptmp, %vr" << ins.a << ", %vr" << ins.b << ";\n  @%ptmp trap " << tk << ";\n"
              << "  sub.u" << w << " %vr" << ins.dst << ", %vr" << ins.a << ", %vr" << ins.b << ";\n";
        } else {
          out << "  .reg " << bty << " %tov_" << pc << ";\n  add.u" << w << " %tov_" << pc << ", %vr" << ins.a << ", %vr" << ins.b << ";\n"
              << "  setp.lo.u" << w << " %ptmp, %tov_" << pc << ", %vr" << ins.a << ";\n  @%ptmp trap " << tk << ";\n"
              << "  mov" << bty << " %vr" << ins.dst << ", %tov_" << pc << ";\n";
        }
      } else {
        out << "  .reg " << bty << " %ts_" << pc << ", %tx1_" << pc << ", %tx2_" << pc << ", %tx3_" << pc << ";\n"
            << "  " << m << ".s" << w << " %ts_" << pc << ", %vr" << ins.a << ", %vr" << ins.b << ";\n"
            << "  xor" << bty << " %tx1_" << pc << ", %vr" << ins.a << ", %vr" << ins.b << ";\n";
        if (k == 5) out << "  not" << bty << " %tx1_" << pc << ", %tx1_" << pc << ";\n";
        out << "  xor" << bty << " %tx2_" << pc << ", %vr" << ins.a << ", %ts_" << pc << ";\n"
            << "  and" << bty << " %tx3_" << pc << ", %tx1_" << pc << ", %tx2_" << pc << ";\n"
            << "  setp.lt.s" << w << " %ptmp, %tx3_" << pc << ", 0;\n  @%ptmp trap " << tk << ";\n"
            << "  mov" << bty << " %vr" << ins.dst << ", %ts_" << pc << ";\n";
      }
      continue;
    }
    if (k == 7 && w <= 32) {
      bool is_s = CTIR_type_is_signed(ins.type);
      uint32_t ww = w * 2;
      const char *wty = is_s ? (ww == 16 ? ".s16" : ww == 32 ? ".s32" : ".s64") : (ww == 16 ? ".u16" : ww == 32 ? ".u32" : ".u64");
      out << "  .reg .b" << ww << " %mw1_" << pc << ", %mw2_" << pc << ", %mwp_" << pc << ", %mwc_" << pc << ";\n"
          << "  .reg " << bty << " %mwl_" << pc << ";\n"
          << "  cvt" << wty << ty << " %mw1_" << pc << ", %vr" << ins.a << ";\n"
          << "  cvt" << wty << ty << " %mw2_" << pc << ", %vr" << ins.b << ";\n"
          << "  mul.lo" << wty << " %mwp_" << pc << ", %mw1_" << pc << ", %mw2_" << pc << ";\n"
          << "  cvt" << ty << wty << " %mwl_" << pc << ", %mwp_" << pc << ";\n"
          << "  cvt" << wty << ty << " %mwc_" << pc << ", %mwl_" << pc << ";\n"
          << "  setp.ne" << wty << " %ptmp, %mwp_" << pc << ", %mwc_" << pc << ";\n  @%ptmp trap 4;\n"
          << "  mov" << bty << " %vr" << ins.dst << ", %mwl_" << pc << ";\n";
      continue;
    }
    if (k == 8) {
      if (CTIR_type_is_signed(ins.type)) {
        uint64_t imin = 1ULL << (w - 1);
        out << "  setp.eq.u" << w << " %ptmp, %vr" << ins.a << ", " << imin << ";\n  @%ptmp trap 5;\n"
            << "  neg.s" << w << " %vr" << ins.dst << ", %vr" << ins.a << ";\n";
      } else {
        out << "  setp.ne.u" << w << " %ptmp, %vr" << ins.a << ", 0;\n  @%ptmp trap 5;\n"
            << "  mov" << bty << " %vr" << ins.dst << ", 0;\n";
      }
      continue;
    }
    if (k == 13 && !CTIR_type_is_signed(ins.type)) {
      out << "  setp.eq" << ty << " %ptmp, %vr" << ins.b << ", 0;\n  @%ptmp trap 7;\n  div" << ty << " %vr" << ins.dst << ", %vr" << ins.a << ", %vr" << ins.b << ";\n";
      continue;
    }
    if (k == 14 && !CTIR_type_is_signed(ins.type)) {
      out << "  setp.eq" << ty << " %ptmp, %vr" << ins.b << ", 0;\n  @%ptmp trap 8;\n  rem" << ty << " %vr" << ins.dst << ", %vr" << ins.a << ", %vr" << ins.b << ";\n";
      continue;
    }
    if (k == 15 || k == 16) {
      coax_t_CTIR_TypeTag tb = arena.reg_types[(size_t)(p.reg_start + ins.b)];
      uint32_t wb = CTIR_type_bits(tb);
      out << "  setp.hs.u" << wb << " %ptmp, %vr" << ins.b << ", " << w << ";\n  @%ptmp trap 9;\n";
      if (k == 15) out << "  shl" << bty << " %vr" << ins.dst << ", %vr" << ins.a << ", %vr" << ins.b << ";\n";
      else out << "  shr" << ty << " %vr" << ins.dst << ", %vr" << ins.a << ", %vr" << ins.b << ";\n";
      continue;
    }
    if (k >= 17 && k <= 19) {
      const char *m = k == 17 ? "and" : k == 18 ? "or" : "xor";
      out << "  " << m << bty << " %vr" << ins.dst << ", %vr" << ins.a << ", %vr" << ins.b << ";\n";
      continue;
    }
    if (k == 20 || k == 21) { out << "  not" << bty << " %vr" << ins.dst << ", %vr" << ins.a << ";\n"; continue; }
    if (k == 22) { out << "  selp" << bty << " %vr" << ins.dst << ", %vr" << ins.b << ", %vr" << ins.c << ", %vr" << ins.a << ";\n"; continue; }
    if (k >= 23 && k <= 26) {
      const char *m = k == 23 ? "add" : k == 24 ? "sub" : k == 25 ? "mul" : (w == 32 && !fastmath ? "div.rn" : w == 32 ? "div.approx" : "div.rn");
      out << "  " << m << (k == 26 ? (w == 32 ? ".f32" : ".f64") : fm_sfx) << " %vr" << ins.dst << ", %vr" << ins.a << ", %vr" << ins.b << ";\n";
      continue;
    }
    if (k == 27) { out << "  neg" << fm_sfx << " %vr" << ins.dst << ", %vr" << ins.a << ";\n"; continue; }
    if (k == 28) {
      coax_t_CTIR_TypeTag ta = arena.reg_types[(size_t)(p.reg_start + ins.a)];
      const char *cm = ins.imm == 0 ? "eq" : ins.imm == 1 ? "neu" : ins.imm == 2 ? "lt" : ins.imm == 3 ? "le" : ins.imm == 4 ? "gt" : "ge";
      out << "  setp." << cm << ptx_ty(ta) << " %vr" << ins.dst << ", %vr" << ins.a << ", %vr" << ins.b << ";\n";
      continue;
    }
    if (k >= 29 && k <= 32) {
      coax_t_CTIR_TypeTag ta = arena.reg_types[(size_t)(p.reg_start + ins.a)];
      bool sa = CTIR_type_is_signed(ta);
      const char *cm = k == 29 ? "eq" : k == 30 ? "ne" : k == 31 ? (sa ? "lt" : "lo") : (sa ? "le" : "ls");
      out << "  setp." << cm << ptx_ty(ta) << " %vr" << ins.dst << ", %vr" << ins.a << ", %vr" << ins.b << ";\n";
      continue;
    }
    if (k == 33 || k == 34) {
      coax_t_CTIR_TypeTag ta = arena.reg_types[(size_t)(p.reg_start + ins.a)];
      out << "  cvt" << ty << ptx_ty(ta) << " %vr" << ins.dst << ", %vr" << ins.a << ";\n";
      continue;
    }
    if (k == 37 || k == 38) {
      coax_t_CTIR_TypeTag et = k == 37 ? ins.type : arena.reg_types[(size_t)(p.reg_start + ins.c)];
      uint32_t bsz = CTIR_type_bits(et) / 8;
      out << "  mul.lo.u64 %rd_tmp, %vr" << ins.b << ", " << bsz << ";\n"
          << "  add.u64 %rd_addr, %vr" << ins.a << ", %rd_tmp;\n";
      if (k == 37) out << "  ld.global" << ptx_ty(et) << " %vr" << ins.dst << ", [%rd_addr];\n";
      else out << "  st.global" << ptx_ty(et) << " [%rd_addr], %vr" << ins.c << ";\n";
      continue;
    }
    return false;
  }
  out << "}\n";
  *ptx_out = out.str();
  return true;
}

static std::string tv_proc_c_symbol(const ProcDecl *p) {
  if (p->export_c || p->foreign || p->bpf_sec.count != 0) return to_std(p->name);
  std::string base = p->scope ? "coax_q" + std::to_string(p->scope) + "p_" + to_std(p->name) : "coax_p_" + to_std(p->name);
  return p->origin ? base + "__" + to_std(p->key) : base;
}

static void maybe_sabotage_ctir(BuiltCtirArena *arena, int64_t proc_id) {
  const char *sab = getenv("COAX_SABOTAGE_CTIR");
  if (!sab || !*sab || strcmp(sab, "0") == 0) return;
  const coax_t_CTIR_Proc &p = arena->procs[(size_t)proc_id];
  for (int64_t pc = 0; pc < p.inst_count; ++pc) {
    auto &ins = arena->insts[(size_t)(p.inst_start + pc)];
    if (ins.op == COAX_CTIR_Op_CONST_INT) { ins.imm ^= 1; return; }
    if (ins.op == COAX_CTIR_Op_CONST_BOOL) { ins.imm ^= 1; return; }
    if (ins.op == COAX_CTIR_Op_ADD_CHK || ins.op == COAX_CTIR_Op_ADD_WRAP) {
      ins.op = COAX_CTIR_Op_SUB_WRAP;
      return;
    }
  }
}

static std::string make_tv_tmpdir() {
  const char *tmp = getenv("TMPDIR");
  std::string dir = std::string(tmp && *tmp ? tmp : "/tmp");
  if (dir.back() != '/') dir += '/';
  dir += "coax-tv-XXXXXX";
  if (!mkdtemp(&dir[0])) return "";
  return dir;
}

static bool verify_ctir_lockstep_file(File *file, EmitOptions opts, bool run_c11_harness) {
  opts.wrapping = false; // Evaluator always runs checked semantics; lockstep compares Evaluator == CTIR(checked) == C11(checked)
  bool all_ok = true;
  // 1. Lockstep across #test declarations: Evaluator == CTIR == Native C11
  if (file->checks.count > 0) {
    std::vector<bool> want((size_t)file->checks.count, false);
    bool any_want = false;
    for (int32_t i = 0; i < file->checks.count; ++i) {
      if (!file->checks[i]->forall) { want[(size_t)i] = true; any_want = true; }
    }
    if (any_want && run_c11_harness && (g_native.file != file || g_native.results.size() != (size_t)file->checks.count)) {
      native_run(file, want, TEST_STEPS, true);
    }
    for (int32_t i = 0; i < file->checks.count; ++i) {
      CheckDecl *c = file->checks[i];
      if (c->forall || !c->proc) continue;
      BuiltCtirArena arena;
      int64_t root_id = -1;
      if (!lower_proc_closure(file, c->proc, opts.wrapping, false, &arena, &root_id)) continue;
      maybe_sabotage_ctir(&arena, root_id);
      CheckOutcome ev = run_check(file, c, c->steps ? c->steps : TEST_STEPS, false);
      if (ev.over_budget) continue;
      coax_t_CTIR_Outcome co = CTIR_eval_proc(arena.module(), root_id, {nullptr, 0}, {nullptr, 0}, {nullptr, 0}, 1000000);
      if (co.status == COAX_CTIR_Status_STEP_BUDGET) continue;
      bool ctir_pass = (co.status == COAX_CTIR_Status_OK);
      bool has_c11 = (g_native.file == file && (size_t)i < g_native.results.size() &&
                      (g_native.results[(size_t)i].state == NativeResult::passed || g_native.results[(size_t)i].state == NativeResult::trapped));
      bool c11_pass = has_c11 ? (g_native.results[(size_t)i].state == NativeResult::passed) : ev.passed;
      if (ev.passed != ctir_pass || ctir_pass != c11_pass) {
        error_at(file->src, c->loc, "E0720",
                 "CTIR operational semantics diverged in #test '" + to_std(c->name) + "': evaluator=" +
                 (ev.passed ? "ok" : "trapped") + ", ctir=" + (ctir_pass ? "ok" : "trapped") +
                 ", c11=" + (c11_pass ? "ok" : "trapped"));
        all_ok = false;
      }
    }
  }

  // 2. Three-way scalar procedure probe lockstep: Evaluator == CTIR == Native C11
  struct ProbeCase {
    ProcDecl *proc = nullptr;
    coax_t_CTIR_TypeTag rtag = COAX_CTIR_TypeTag_VOID;
    std::vector<coax_t_CTIR_TypeTag> ptags;
    std::vector<uint64_t> args;
    bool ev_trap = false, ctir_trap = false;
    uint64_t ev_bits = 0, ctir_bits = 0;
  };
  std::vector<ProbeCase> probes;
  static const uint64_t kSeeds[4] = {0ULL, 1ULL, 0xffffffffffffffffULL, 7ULL};
  for (ProcDecl *p : file->procs) {
    if (!p->root_source || p->check_unit || p->foreign || p->generic || !p->body || str_eq(p->name, "main")) continue;
    if (p->params.count > 4) continue;
    coax_t_CTIR_TypeTag rtag = COAX_CTIR_TypeTag_INVALID;
    if (!type_to_ctir(p->ret, &rtag) || rtag == COAX_CTIR_TypeTag_SLICE) continue;
    std::vector<coax_t_CTIR_TypeTag> ptags;
    bool scalar_ok = true;
    for (const Param &prm : p->params) {
      coax_t_CTIR_TypeTag pt = COAX_CTIR_TypeTag_INVALID;
      if (prm.mode != 0 || !type_to_ctir(prm.type, &pt) || !CTIR_type_is_scalar(pt)) { scalar_ok = false; break; }
      ptags.push_back(pt);
    }
    if (!scalar_ok) continue;
    BuiltCtirArena arena;
    int64_t root_id = -1;
    if (!lower_proc_closure(file, p, opts.wrapping, false, &arena, &root_id)) continue;
    maybe_sabotage_ctir(&arena, root_id);
    int n_probes = p->params.count == 0 ? 1 : 4;
    for (int pi = 0; pi < n_probes; ++pi) {
      ProbeCase pc;
      pc.proc = p; pc.rtag = rtag; pc.ptags = ptags;
      std::vector<coax_t_CTIR_Val> cargs;
      Evaluator ev{file};
      ev.quiet = true;
      ev.max_steps = 200000;
      ev.ensure_slots(p);
      CtFrame frame; frame.procedure = p;
      for (size_t ai = 0; ai < ptags.size(); ++ai) {
        coax_t_CTIR_TypeTag pt = ptags[ai];
        uint32_t wb = CTIR_type_bits(pt);
        uint64_t raw = (pt == COAX_CTIR_TypeTag_BOOL) ? ((pi + ai) & 1ULL)
                     : CTIR_type_is_float(pt) ? (wb == 32 ? 0x3fc00000ULL : 0x3ff8000000000000ULL)
                     : (kSeeds[(pi + ai) & 3] & CTIR_width_mask(wb));
        pc.args.push_back(raw);
        cargs.push_back(pt == COAX_CTIR_TypeTag_BOOL ? CTIR_val_bool(raw != 0)
                      : CTIR_type_is_float(pt) ? CTIR_val_float(pt, raw) : CTIR_val_int(pt, raw));
        Value v;
        if (CTIR_type_is_float(pt)) {
          v.type = p->params[(int32_t)ai].type;
          if (wb == 32) { uint32_t u = (uint32_t)raw; float f = 0; memcpy(&f, &u, 4); v.f = (double)f; }
          else { double d = 0; memcpy(&d, &raw, 8); v.f = d; }
        } else {
          uint64_t sbits = (CTIR_type_is_signed(pt) && wb < 64 && (raw & (1ULL << (wb - 1)))) ? (raw | (~0ULL << wb)) : raw;
          v = ev.scalar(p->params[(int32_t)ai].type, sbits);
        }
        frame.locals.push_back({p->params[(int32_t)ai].name, v, true});
      }
      Value ret_v;
      try { ev.stmt(p->body, frame, &ret_v); } catch (...) { ev.failed = true; }
      if (ev.failed && ev.fail_code == "E0400") continue;
      pc.ev_trap = ev.failed;
      if (!ev.failed && rtag != COAX_CTIR_TypeTag_VOID) {
        if (CTIR_type_is_float(rtag)) {
          if (CTIR_type_bits(rtag) == 32) { float f = (float)ret_v.f; uint32_t u = 0; memcpy(&u, &f, 4); pc.ev_bits = u; }
          else { memcpy(&pc.ev_bits, &ret_v.f, 8); }
        } else {
          pc.ev_bits = ret_v.bits & CTIR_width_mask(CTIR_type_bits(rtag));
        }
      }
      coax_t_CTIR_Outcome co = CTIR_eval_proc(arena.module(), root_id, {cargs.data(), (int64_t)cargs.size()}, {nullptr, 0}, {nullptr, 0}, 200000);
      if (co.status == COAX_CTIR_Status_STEP_BUDGET) continue;
      pc.ctir_trap = (co.status != COAX_CTIR_Status_OK);
      pc.ctir_bits = pc.ctir_trap ? 0 : (co.ret_val.bits & CTIR_width_mask(CTIR_type_bits(rtag)));
      if (pc.ev_trap != pc.ctir_trap || (!pc.ev_trap && pc.ev_bits != pc.ctir_bits)) {
        error_at(file->src, p->loc, "E0720",
                 "CTIR operational semantics diverged from evaluator on '" + to_std(p->name) + "'");
        all_ok = false;
      } else {
        probes.push_back(pc);
      }
    }
  }

  if (run_c11_harness && !probes.empty() && all_ok) {
    EmitOptions copts = opts;
    copts.library = true;
    std::string c_code = emit_c(file, copts);
    size_t tp = c_code.find("static void coax_trap(");
    if (tp == std::string::npos) tp = c_code.find("static _Noreturn void coax_trap(");
    if (tp != std::string::npos) {
      size_t br = c_code.find('}', tp);
      if (br != std::string::npos) {
        c_code = "#include <setjmp.h>\nstatic jmp_buf coax_ls_jb;\n" +
                 c_code.substr(0, tp) +
                 "static _Noreturn void coax_trap(const char *what, int32_t line) { (void)what; (void)line; longjmp(coax_ls_jb, 1); }" +
                 c_code.substr(br + 1);
      }
    }
    auto c_scalar_cast = [](coax_t_CTIR_TypeTag t, uint64_t raw) -> std::string {
      char buf[64];
      if (t == COAX_CTIR_TypeTag_BOOL) return raw ? "(_Bool)1" : "(_Bool)0";
      if (t == COAX_CTIR_TypeTag_F32) { snprintf(buf, sizeof buf, "coax_ls_f32(0x%08xU)", (uint32_t)raw); return buf; }
      if (t == COAX_CTIR_TypeTag_F64) { snprintf(buf, sizeof buf, "coax_ls_f64(0x%016llxULL)", (unsigned long long)raw); return buf; }
      const char *ct = t == COAX_CTIR_TypeTag_S8 ? "int8_t" : t == COAX_CTIR_TypeTag_U8 ? "uint8_t"
                     : t == COAX_CTIR_TypeTag_S16 ? "int16_t" : t == COAX_CTIR_TypeTag_U16 ? "uint16_t"
                     : t == COAX_CTIR_TypeTag_S32 ? "int32_t" : t == COAX_CTIR_TypeTag_U32 ? "uint32_t"
                     : t == COAX_CTIR_TypeTag_S64 ? "int64_t" : "uint64_t";
      snprintf(buf, sizeof buf, "(%s)0x%llxULL", ct, (unsigned long long)raw);
      return buf;
    };
    std::ostringstream drv;
    drv << "\nstatic float coax_ls_f32(uint32_t u){float f;memcpy(&f,&u,4);return f;}\n"
        << "static double coax_ls_f64(uint64_t u){double d;memcpy(&d,&u,8);return d;}\n"
        << "int main(void) {\n";
    for (size_t idx = 0; idx < probes.size(); ++idx) {
      const ProbeCase &pc = probes[idx];
      std::string call = tv_proc_c_symbol(pc.proc) + "(";
      for (size_t a = 0; a < pc.args.size(); ++a) {
        if (a) call += ", ";
        call += c_scalar_cast(pc.ptags[a], pc.args[a]);
      }
      call += ")";
      drv << "  if (setjmp(coax_ls_jb) == 0) {\n";
      if (pc.rtag == COAX_CTIR_TypeTag_VOID) {
        drv << "    " << call << "; printf(\"0 0\\n\");\n";
      } else if (pc.rtag == COAX_CTIR_TypeTag_F32) {
        drv << "    float r = " << call << "; uint32_t u = 0; memcpy(&u, &r, 4); printf(\"0 %llu\\n\", (unsigned long long)u);\n";
      } else if (pc.rtag == COAX_CTIR_TypeTag_F64) {
        drv << "    double r = " << call << "; uint64_t u = 0; memcpy(&u, &r, 8); printf(\"0 %llu\\n\", (unsigned long long)u);\n";
      } else {
        uint64_t m = CTIR_width_mask(CTIR_type_bits(pc.rtag));
        drv << "    uint64_t r = ((uint64_t)(" << call << ")) & " << m << "ULL; printf(\"0 %llu\\n\", (unsigned long long)r);\n";
      }
      drv << "  } else { printf(\"1 0\\n\"); }\n";
    }
    drv << "  return 0;\n}\n";
    std::string dir = make_tv_tmpdir();
    if (!dir.empty()) {
      std::string cpath = dir + "/ls.c", bin = dir + "/ls";
      if (write_file(cpath, c_code + drv.str())) {
        const char *cc = getenv("COAX_CC");
        std::string cc_bin = (cc && *cc) ? cc : "cc";
        std::string out_txt;
        if (run_cmd_capture({cc_bin, "-std=c11", "-O1", cpath, "-lm", "-o", bin}, cpath, &out_txt) &&
            run_cmd_capture({bin}, bin, &out_txt)) {
          std::istringstream iss(out_txt);
          for (size_t idx = 0; idx < probes.size(); ++idx) {
            int tr = 0; unsigned long long bits = 0;
            if (!(iss >> tr >> bits)) break;
            const ProbeCase &pc = probes[idx];
            bool c11_tr = (tr != 0);
            bool same = (c11_tr == pc.ctir_trap);
            if (same && !c11_tr && pc.rtag != COAX_CTIR_TypeTag_VOID) {
              if (CTIR_type_is_float(pc.rtag)) {
                bool nan_a = (CTIR_type_bits(pc.rtag) == 32) ? (((bits & 0x7f800000ULL) == 0x7f800000ULL) && (bits & 0x7fffffULL))
                                                             : (((bits & 0x7ff0000000000000ULL) == 0x7ff0000000000000ULL) && (bits & 0xfffffffffffffULL));
                bool nan_b = (CTIR_type_bits(pc.rtag) == 32) ? (((pc.ctir_bits & 0x7f800000ULL) == 0x7f800000ULL) && (pc.ctir_bits & 0x7fffffULL))
                                                             : (((pc.ctir_bits & 0x7ff0000000000000ULL) == 0x7ff0000000000000ULL) && (pc.ctir_bits & 0xfffffffffffffULL));
                same = (nan_a && nan_b) || (bits == pc.ctir_bits);
              } else {
                same = ((uint64_t)bits == pc.ctir_bits);
              }
            }
            if (!same) {
              error_at(file->src, pc.proc->loc, "E0720",
                       "CTIR operational semantics diverged from lowered C11 on '" + to_std(pc.proc->name) + "'");
              all_ok = false;
              break;
            }
          }
        }
      }
      run_process({"rm", "-rf", dir});
    }
  }
  return all_ok;
}

struct TvCliOptions {
  std::string target = "llvm";
  std::string proc_filter;
  std::string emit_artifact;
  std::string artifact_in;
  std::string receipt_path;
  int slice_len = 8;
  bool fastmath = false;
  bool allow_fastmath = false;
};

static std::string format_tv_cex(const ProcDecl *p, const coax_t_TV_Verdict &vd,
                                 const std::vector<uint64_t> &cex_v, const std::vector<coax_t_PV_ReadWitness> &cex_r) {
  if (vd.fail_code == TV_FAIL_INVALID || vd.fail_code == TV_FAIL_BUDGET || vd.fail_code == TV_FAIL_FASTMATH_STRICT) return "";
  std::ostringstream ss;
  for (int32_t i = 0; i < p->params.count && (size_t)i < cex_v.size(); ++i) {
    if (i > 0) ss << ", ";
    const Param &prm = p->params[i];
    ss << to_std(prm.name) << " = ";
    coax_t_CTIR_TypeTag pt = COAX_CTIR_TypeTag_VOID;
    type_to_ctir(prm.type, &pt);
    if (pt == COAX_CTIR_TypeTag_SLICE) {
      ss << "slice[..]";
    } else if (pt == COAX_CTIR_TypeTag_BOOL) {
      ss << (cex_v[(size_t)i] ? "true" : "false");
    } else if (CTIR_type_is_signed(pt)) {
      uint32_t w = CTIR_type_bits(pt);
      uint64_t raw = cex_v[(size_t)i] & CTIR_width_mask(w);
      int64_t sv = (w < 64 && (raw & (1ULL << (w - 1)))) ? (int64_t)(raw | (~0ULL << w)) : (int64_t)raw;
      ss << sv << " (0x" << std::hex << raw << std::dec << ")";
    } else {
      ss << cex_v[(size_t)i] << " (0x" << std::hex << cex_v[(size_t)i] << std::dec << ")";
    }
  }
  for (const auto &rw : cex_r) {
    if (rw.arr_id >= 0 && rw.idx_bits < 64) {
      if (ss.tellp() > 0) ss << ", ";
      ss << "mem[" << rw.idx_bits << "] = 0x" << std::hex << rw.val_bits << std::dec;
    }
  }
  return ss.str();
}

static int verify_codegen_cmd(const char *input, EmitOptions opts, const TvCliOptions &tv) {
  opts.library = true;
  Source src;
  Arena arena;
  File file;
  if (!front_end(input, &src, &arena, &file, opts, 1)) {
    if (g_error_count && !g_json_errors) fprintf(stderr, "%d error%s\n", g_error_count, g_error_count == 1 ? "" : "s");
    return 1;
  }

  std::vector<std::string> targets;
  if (tv.target == "all") {
    targets = {"llvm", "arm64", "x86_64", "ptx", "spirv"};
  } else {
    std::istringstream ts(tv.target);
    std::string item;
    while (std::getline(ts, item, ',')) {
      item = trim_ws(item);
      if (item == "llvm" || item == "arm64" || item == "x86_64" || item == "ptx" || item == "spirv") targets.push_back(item);
      else {
        fprintf(stderr, "coax: unknown verify-codegen target '%s' (expected llvm, arm64, x86_64, ptx, spirv, or all)\n", item.c_str());
        return 1;
      }
    }
  }
  if (targets.empty()) { fprintf(stderr, "coax: verify-codegen requires at least one --target\n"); return 1; }
  if ((!tv.emit_artifact.empty() || !tv.artifact_in.empty()) && targets.size() != 1) {
    fprintf(stderr, "coax: --artifact / --emit-artifact requires a single --target\n");
    return 1;
  }

  bool lockstep_ok = verify_ctir_lockstep_file(&file, opts, true);
  bool overall_ok = lockstep_ok;

  std::string full_c = emit_c(&file, opts);
  std::string clang_bin = find_clang_bin();
  std::string opt_flag = "-O" + std::to_string(opts.optimization > 0 ? opts.optimization : 0);
  uint64_t max_steps = opts.prove_steps ? opts.prove_steps : 250000ULL;

  std::vector<ProcDecl *> procs;
  for (ProcDecl *p : file.procs) {
    if (!p->root_source || p->check_unit || p->foreign || p->generic || !p->body || str_eq(p->name, "main")) continue;
    if (!tv.proc_filter.empty() && to_std(p->name) != tv.proc_filter) continue;
    procs.push_back(p);
  }
  if (procs.empty()) {
    error_at(&src, {1, 1, 0}, "E0721",
             tv.proc_filter.empty() ? "no procedures eligible for translation validation"
                                    : "procedure '" + tv.proc_filter + "' not found for translation validation");
    return 1;
  }

  std::string tmp_dir = make_tv_tmpdir();
  std::ostringstream rows_json;
  bool first_row = true;

  for (ProcDecl *p : procs) {
    BuiltCtirArena ctir;
    int64_t pid = -1;
    if (!lower_proc_closure(&file, p, opts.wrapping, /*unroll_for_tv=*/true, &ctir, &pid)) {
      if (!tv.proc_filter.empty()) {
        error_at(&src, p->loc, "E0721", "procedure '" + to_std(p->name) + "' exceeds bounded CTIR translation-validation subset");
        overall_ok = false;
      }
      continue;
    }
    coax_t_CTIR_TypeTag mem_elem = COAX_CTIR_TypeTag_VOID;
    int mem_len = 0;
    for (const Param &prm : p->params) {
      coax_t_CTIR_TypeTag et = COAX_CTIR_TypeTag_VOID;
      if (slice_elem_ctir(prm.type, &et, nullptr)) { mem_elem = et; mem_len = tv.slice_len; break; }
    }
    std::string fn_sym = tv_proc_c_symbol(p);
    std::string prep_c = prepare_c_for_target_asm(full_c, fn_sym);
    std::string c_path = tmp_dir + "/" + fn_sym + ".c";
    write_file(c_path, prep_c);

    for (const std::string &tgt : targets) {
      coax_t_TV_Verdict vd{};
      int target_insts = 0;
      std::vector<uint64_t> cex_v(64, 0);
      std::vector<coax_t_PV_ReadWitness> cex_r(64, coax_t_PV_ReadWitness{-1, 0, 0});
      coax_v_u64 cv_sl{cex_v.data(), (int64_t)cex_v.size()};
      coax_v_t_PV_ReadWitness cr_sl{cex_r.data(), (int64_t)cex_r.size()};

      if (tgt == "spirv") {
        std::vector<uint32_t> spv_words;
        bool got_spv = false;
        if (!tv.artifact_in.empty()) {
          std::string raw;
          if (read_record(tv.artifact_in, &raw) && raw.size() >= 20 && (raw.size() % 4) == 0) {
            spv_words.resize(raw.size() / 4);
            memcpy(spv_words.data(), raw.data(), raw.size());
            got_spv = true;
          }
        } else {
          got_spv = emit_compute_spirv_words(ctir, pid, tv.fastmath, &spv_words);
          if (got_spv && !tv.emit_artifact.empty()) {
            std::string raw((const char *)spv_words.data(), spv_words.size() * 4);
            write_file(tv.emit_artifact, raw);
          }
        }
        target_insts = (int)spv_words.size();
        if (!got_spv) { vd.ok = false; vd.fail_code = TV_FAIL_INVALID; }
        else {
          vd = TVS_verify_spirv(ctir.module(), pid, {spv_words.data(), (int64_t)spv_words.size()},
                                0, mem_elem, mem_len, p->no_traps, tv.allow_fastmath, max_steps, cv_sl, cr_sl);
        }
      } else if (tgt == "ptx") {
        std::string ptx_txt;
        bool got_ptx = !tv.artifact_in.empty() ? read_record(tv.artifact_in, &ptx_txt)
                                               : emit_ptx_from_ctir(ctir, pid, p, tv.fastmath, &ptx_txt);
        if (got_ptx && !tv.emit_artifact.empty()) write_file(tv.emit_artifact, ptx_txt);
        std::vector<coax_t_TVP_Inst> pinsts;
        coax_t_TVP_Prog pprog{};
        pprog.proved_no_traps = p->no_traps;
        pprog.allow_fastmath = tv.allow_fastmath;
        if (!got_ptx || !parse_ptx_func(ptx_txt, p, mem_len, &pinsts, &pprog)) {
          vd.ok = false; vd.fail_code = TV_FAIL_INVALID;
        } else {
          target_insts = (int)pinsts.size();
          vd = TVP_verify_ptx(ctir.module(), pid, pprog, mem_elem, max_steps, cv_sl, cr_sl);
        }
      } else {
        std::string art_txt;
        bool got_art = false;
        if (!tv.artifact_in.empty()) {
          got_art = read_record(tv.artifact_in, &art_txt);
        } else {
          std::vector<std::string> cmd = {clang_bin, "-std=c11", opt_flag, "-fno-vectorize", "-fno-slp-vectorize", "-fno-stack-protector"};
          if (tv.fastmath) cmd.push_back("-ffast-math");
          if (tgt == "llvm") {
            cmd.insert(cmd.end(), {"-S", "-emit-llvm", c_path, "-o", "-"});
          } else if (tgt == "arm64") {
#if defined(__APPLE__)
            cmd.insert(cmd.end(), {"--target=arm64-apple-macosx14.0", "-S", c_path, "-o", "-"});
#else
            cmd.insert(cmd.end(), {"--target=aarch64-unknown-linux-gnu", "-S", c_path, "-o", "-"});
#endif
          } else {
#if defined(__APPLE__)
            cmd.insert(cmd.end(), {"--target=x86_64-apple-macosx14.0", "-S", c_path, "-o", "-"});
#else
            cmd.insert(cmd.end(), {"--target=x86_64-unknown-linux-gnu", "-S", c_path, "-o", "-"});
#endif
          }
          got_art = run_cmd_capture(cmd, c_path, &art_txt);
          if (got_art && !tv.emit_artifact.empty()) write_file(tv.emit_artifact, art_txt);
        }
        TargetIrBuild tb;
        bool parsed = got_art && (tgt == "llvm" ? parse_llvm_ir_func(art_txt, fn_sym, p, mem_len, &tb)
                                : tgt == "arm64" ? parse_arm64_func(art_txt, fn_sym, p, mem_len, &tb)
                                                 : parse_x86_64_func(art_txt, fn_sym, p, mem_len, &tb));
        if (!parsed) {
          vd.ok = false; vd.fail_code = TV_FAIL_INVALID;
        } else {
          tb.compact();
          target_insts = (int)tb.insts.size();
          coax_t_TV_TargetProg tprog{};
          tprog.target = tgt == "llvm" ? TV_TARGET_LLVM : tgt == "arm64" ? TV_TARGET_ARM64 : TV_TARGET_X86_64;
          tprog.param_count = tb.param_count;
          tprog.reg_count = tb.reg_count;
          tprog.ret_width = tb.ret_width;
          tprog.mem_elem_width = tb.mem_elem_width;
          tprog.mem_len = tb.mem_len;
          tprog.proved_no_traps = p->no_traps;
          tprog.allow_fastmath = tv.allow_fastmath;
          tprog.insts = {tb.insts.data(), (int64_t)tb.insts.size()};
          vd = TV_verify_refinement(ctir.module(), pid, tprog, mem_elem, max_steps, cv_sl, cr_sl);
        }
      }

      coax_string ftxt = TV_fail_text(vd.fail_code);
      std::string reason((const char *)ftxt.data, (size_t)ftxt.count);
      std::string cex_str = vd.ok ? "" : format_tv_cex(p, vd, cex_v, cex_r);
      const char *eng = vd.engine == 1 ? "egraph" : vd.engine == 2 ? "omega" : vd.engine == 3 ? "bitblast" : "none";
      char ph_buf[32];
      snprintf(ph_buf, sizeof ph_buf, "0x%016llx", (unsigned long long)vd.proof_hash);

      if (!first_row) rows_json << ",";
      first_row = false;
      rows_json << "\n    {\"procedure\":" << json_string(to_std(p->name))
                << ",\"target\":" << json_string(tgt)
                << ",\"ok\":" << (vd.ok ? "true" : "false")
                << ",\"engine\":" << json_string(eng)
                << ",\"steps_used\":" << vd.steps_used
                << ",\"ctir_insts\":" << ctir.procs[(size_t)pid].inst_count
                << ",\"target_insts\":" << target_insts
                << ",\"proof_hash\":" << json_string(ph_buf);
      if (!vd.ok) {
        rows_json << ",\"fail_code\":" << vd.fail_code
                  << ",\"bad_pc\":" << vd.bad_pc
                  << ",\"reason\":" << json_string(reason)
                  << ",\"counterexample\":" << json_string(cex_str);
      }
      rows_json << "}";

      if (!vd.ok) {
        overall_ok = false;
        std::string msg = "translation validation failed for '" + to_std(p->name) + "' on target '" + tgt + "': " + reason;
        if (vd.bad_pc >= 0) msg += " (target inst #" + std::to_string(vd.bad_pc) + ")";
        if (!cex_str.empty()) msg += "; counterexample: " + cex_str;
        error_at(&src, p->loc, "E0721", msg);
      } else if (!g_json_errors) {
        printf("ok   verify-codegen %s [%s %s] (%s, %llu steps, proof %s)\n",
               to_std(p->name).c_str(), tgt.c_str(), opt_flag.c_str(), eng, (unsigned long long)vd.steps_used, ph_buf);
      }
    }
  }

  if (!tmp_dir.empty()) run_process({"rm", "-rf", tmp_dir});

  std::ostringstream receipt;
  receipt << "{\n  \"schema\": \"coax.tv.v1\",\n"
          << "  \"source\": " << json_string(input) << ",\n"
          << "  \"ok\": " << (overall_ok ? "true" : "false") << ",\n"
          << "  \"lockstep_ok\": " << (lockstep_ok ? "true" : "false") << ",\n"
          << "  \"opt_level\": " << (opts.optimization > 0 ? opts.optimization : 0) << ",\n"
          << "  \"results\": [" << rows_json.str() << "\n  ]\n}\n";
  if (!tv.receipt_path.empty()) write_file(tv.receipt_path, receipt.str());
  if (g_json_errors && !g_diagnostics_json) fwrite(receipt.str().data(), 1, receipt.str().size(), stdout);
  if (!overall_ok && g_error_count && !g_json_errors) {
    fprintf(stderr, "%d error%s\n", g_error_count, g_error_count == 1 ? "" : "s");
  }
  return overall_ok ? 0 : 1;
}

}  // namespace ctir_tv
}  // namespace coax
#endif
