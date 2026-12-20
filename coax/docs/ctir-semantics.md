# Coax Core Typed IR (`CTIR`) Formal Operational Semantics

Status: **Implemented (`OpenAgentsInc/coax#33`)**, 2026-12-19.
Canonical `#authority;` modules:
- `coax/lib/compiler/ctir/ir.coax` — IR types, 48-opcode instruction set, static CFG & `#transaction` validator
- `coax/lib/compiler/ctir/semantics.coax` — Total deterministic small-step machine `CTIR_step` and bounded evaluator `CTIR_eval_proc`
- `coax/lib/compiler/ctir/lower.coax` — Structured AST-to-`CTIR` builder, control-flow/transaction lowering, and lockstep outcome equivalence
- `coax/lib/compiler/ctir/tv_llvm.coax` — Symbolic `QF_AUFBV` + `egraph` refinement kernel (`CTIR ⊑ Target`) for LLVM IR, ARM64, and x86-64
- `coax/lib/compiler/ctir/tv_ptx.coax` — NVIDIA CUDA PTX translation validator (`shl`/`shr` clamping, `mad.lo`, `dp4a`, `.rn` vs `.ftz`)
- `coax/lib/compiler/ctir/tv_spirv.coax` — Vulkan SPIR-V 1.3 binary module decoder and translation validator

---

## 1. Purpose & Role in the Compiler Architecture

Coax compiles single-source programs across heterogeneous targets: host C (`--c`), native `arm64` and `x86_64` binaries (`clang -O0` / `-O2`), Apple Metal 4 compute (`--metal-compute`), NVIDIA CUDA PTX (`--cuda`), Vulkan SPIR-V (`--spirv`), and WebGPU WGSL (`--wgsl`), alongside the compile-time evaluator (`#run`, `#test`, `#forall`).

Rather than trusting prose specifications or maintaining separate per-backend correctness arguments, `CTIR` serves as the **single mechanized semantic bottleneck** between type-checked Coax ASTs and every backend emitter:

```text
Checked Coax AST
       │
       ├──► Tree Evaluator (eval.cpp) ◄── lockstep differential #test / #forall ──┐
       │                                                                          │
       ▼                                                                          │
  CTIR_lower_proc  ──►  CTIR_validate_module  ──►  CTIR_step / CTIR_eval_proc ────┘
                                                          │
                       ┌──────────────────────────────────┼──────────────────────────────────┐
                       ▼                                  ▼                                  ▼
                LLVM IR (-O0/-O2)                 arm64 / x86_64                     PTX / SPIR-V
             (CTIR ⊑ llvm, Z3/Alive2)         (CTIR ⊑ arm64, x86_64)            (CTIR ⊑ ptx, spirv)
```

Every module in `coax/lib/compiler/ctir/` is governed by `#authority;` with **zero surviving mutants** under `coax mutate --root-only --library`, ensuring every type guard, overflow bound, IEEE-754 rounding bit, slice provenance check, and `#transaction` rollback step is witnessed by executable `#test` and `#forall` checks in both the compile-time evaluator and compiled native C (`COAX_NATIVE_CHECKS=compare`).

---

## 2. Type Universe, Values & Trap Taxonomy

### 2.1 Scalar & Slice Types (`CTIR_TypeTag`)

Every register, memory element, and procedure signature in `CTIR` carries an explicit `CTIR_TypeTag` (`enum u8`):

| Variant | Code | Bit Width $w$ | Category | Canonical `CTIR_Val` Representation |
| :--- | ---: | ---: | :--- | :--- |
| `VOID` | `0` | `0` | Void (return-only) | `bits = 0`, `mem_id = -1` |
| `BOOL` | `1` | `1` | Scalar boolean | `bits ∈ {0, 1}` |
| `S8` | `2` | `8` | Signed two's-complement integer | `bits & 0xff == bits` (`bits >> 8 == 0`) |
| `S16` | `3` | `16` | Signed two's-complement integer | `bits & 0xffff == bits` |
| `S32` | `4` | `32` | Signed two's-complement integer | `bits & 0xffff_ffff == bits` |
| `S64` | `5` | `64` | Signed two's-complement integer | Full 64-bit two's-complement pattern |
| `U8` | `6` | `8` | Unsigned integer | `bits & 0xff == bits` |
| `U16` | `7` | `16` | Unsigned integer | `bits & 0xffff == bits` |
| `U32` | `8` | `32` | Unsigned integer | `bits & 0xffff_ffff == bits` |
| `U64` | `9` | `64` | Unsigned integer | Full 64-bit unsigned pattern |
| `F32` | `10` | `32` | IEEE-754 binary32 float | `bits & 0xffff_ffff == bits` (raw IEEE-754 binary32 bits) |
| `F64` | `11` | `64` | IEEE-754 binary64 float | Full 64-bit IEEE-754 binary64 bit pattern |
| `SLICE` | `12` | `0` | Provenance-carrying fat slice | `(mem_id, offset, len, elem_tag, read_only)`, `bits = 0` |
| `INVALID` | `13` | `0` | Rejected sentinel | Rejected by `CTIR_type_valid` and `CTIR_validate_*` |

Type predicates (`#export_c`):
- `CTIR_type_valid(t)`: `t ∉ {VOID, INVALID}` (`1 <= t <= 12`).
- `CTIR_type_is_int(t)`: `t ∈ {S8, S16, S32, S64, U8, U16, U32, U64}` (`2 <= t <= 9`).
- `CTIR_type_is_signed(t)`: `t ∈ {S8, S16, S32, S64}` (`2 <= t <= 5`).
- `CTIR_type_is_float(t)`: `t ∈ {F32, F64}` (`10 <= t <= 11`).
- `CTIR_type_is_number(t)`: `CTIR_type_is_int(t) || CTIR_type_is_float(t)` (`2 <= t <= 11`).
- `CTIR_type_is_scalar(t)`: `t ∈ {BOOL..F64}` (`1 <= t <= 11`); only scalar types may inhabit `CTIR_MemSlot.elem_type` (nested views `[][]T` are forbidden, matching `CK_nests`).

### 2.2 Explicit Trap Taxonomy (`CTIR_TrapKind`)

Traps in Coax are **deterministic observable outcomes**, never undefined behavior. Codes `1..12` align 1-for-1 with `SM_reason` in `coax/lib/compiler/native-semantics.coax`:

| `CTIR_TrapKind` | Code | Runtime `coax_trap` String (`CTIR_trap_text`) | Compile-Time Diagnostic | Triggering Instructions |
| :--- | ---: | :--- | :--- | :--- |
| `NONE` | `0` | `""` | — | Untrapped state |
| `ASSERT_FAILED` | `1` | `"assertion failed"` | `E0406` | `ASSERT`, `TRAP(1)` |
| `OVERFLOW_ADD` | `2` | `"integer overflow in '+'"` | `E0410` | `ADD_CHK`, `TRAP(2)` |
| `OVERFLOW_SUB` | `3` | `"integer overflow in '-'"` | `E0410` | `SUB_CHK`, `TRAP(3)` |
| `OVERFLOW_MUL` | `4` | `"integer overflow in '*'"` | `E0410` | `MUL_CHK`, `TRAP(4)` |
| `OVERFLOW_NEG` | `5` | `"integer overflow in unary '-'"` | `E0410` | `NEG_CHK`, `TRAP(5)` |
| `OVERFLOW_DIV` | `6` | `"integer overflow in '/'"` | `E0410` | `DIV` (`INT_MIN / -1`), `TRAP(6)` |
| `DIV_BY_ZERO` | `7` | `"division by zero"` | `E0407` | `DIV` (`b == 0`), `TRAP(7)` |
| `REM_BY_ZERO` | `8` | `"remainder by zero"` | `E0407` | `REM` (`b == 0`), `TRAP(8)` |
| `SHIFT_OUT_OF_RANGE` | `9` | `"shift count out of range"` | `E0410` | `SHL`, `SHR` (`sh < 0` or `sh >= w`), `TRAP(9)` |
| `INDEX_OUT_OF_BOUNDS` | `10` | `"array index out of bounds"` | `E0411` | `SLICE_LOAD`, `SLICE_STORE`, `TRAP(10)` |
| `SLICE_OUT_OF_BOUNDS` | `11` | `"slice range out of bounds"` | `E0411` | `SLICE_SUB`, `TRAP(11)` |
| `CAST_OUT_OF_RANGE` | `12` | `"cast value out of range"` | `E0410` | `CAST_CHK`, `TRAP(12)` |
| `UNREACHABLE` | `13` | `"reached unreachable"` | `E0406` | `TRAP(13)` |
| `INVALID` | `14` | `"invalid trap"` | — | Rejected by `CTIR_validate_proc` |

---

## 3. Module Representation & Static Well-Formedness

### 3.1 Flat Arena Module Layout (`CTIR_Module`)

To obey Coax's zero-nested-views rule (`CK_nests`), `CTIR_Module` stores flat arena slices indexed by POD descriptors:

- **`CTIR_Module`**: `(procs: [] const CTIR_Proc, insts: [] const CTIR_Inst, reg_types: [] const CTIR_TypeTag, mem_slots: [] const CTIR_MemSlot, call_args: [] const int)`.
- **`CTIR_Proc`**: `(ret_type, param_count, reg_start, reg_count, inst_start, inst_count, mem_start, mem_count)`.
  - Frame registers `0 ..< param_count` are immutable parameters; registers `param_count ..< reg_count` are mutable locals and temporaries.
  - Frame memory slots `0 ..< mem_count` declare fixed-size scalar backing allocations `CTIR_MemSlot.{ elem_type, len, read_only }` instantiated fresh upon procedure entry and reclaimed upon `RET`.
- **`CTIR_Inst`**: `(op: CTIR_Op, type: CTIR_TypeTag, dst: int = -1, a: int = -1, b: int = -1, c: int = -1, imm: u64)`.

### 3.2 Static Validator Rules (`CTIR_validate_proc`, `CTIR_validate_module`)

`CTIR_validate_module(m)` returns `CTIR_Validation.{ ok, code, proc_id, pc }` (`CTIR_ValidCode ∈ {OK, BAD_BOUNDS, BAD_OP, BAD_REG, BAD_TYPE, BAD_PC, BAD_TX}`) and enforces:

1. **Bounded Arena Slices (`BAD_BOUNDS`)**:
   - `1 <= m.procs.count <= CTIR_MAX_PROCS (256)`
   - Per procedure: `1 <= inst_count <= CTIR_MAX_INSTS (2048)`, `0 <= param_count <= reg_count <= CTIR_MAX_REGS (512)`, `0 <= mem_count <= CTIR_MAX_MEM_SLOTS (64)`, `ret_type != INVALID`, and all sub-ranges `[start ..< start + count]` lie within `m.insts`, `m.reg_types`, and `m.mem_slots`.
   - Every register `r` has `CTIR_type_valid(reg_types[reg_start + r])`; every `CTIR_MemSlot` has `CTIR_type_is_scalar(elem_type)` and `0 <= len <= CTIR_MAX_MEM_LEN (65536)`.
2. **Parameter Immutability & Register Bounds (`BAD_REG`)**:
   - Every instruction writing a register requires `param_count <= dst < reg_count`. Instructions without a destination (`SLICE_STORE`, `TX_BEGIN`, `TX_COMMIT`, `TX_ABORT`, `TRAP`, `ASSERT`, `BR`, `BR_COND`, `RET`, void `CALL`) require `dst == -1`.
   - Every read operand register lies in `0 ..< reg_count`; unused operand slots carry `-1`.
3. **Exact Type & Canonical Immediate Discipline (`BAD_TYPE`)**:
   - Destination register type must equal `ins.type`, operand types must satisfy the opcode's domain rule (Section 5), and unused `imm` fields must be `0` (`CONST_INT` and `CONST_F64` require `(imm & CTIR_width_mask(w)) == imm`; `CONST_BOOL` requires `imm <= 1`; `FCMP` requires `imm <= 5`; `TRAP` requires `1 <= imm <= 13`).
4. **Terminator & Branch Target Discipline (`BAD_PC`)**:
   - All jump targets (`BR.b`, `BR_COND.b`, `BR_COND.c`) satisfy `0 <= target_pc < inst_count`, and the final instruction `insts[inst_start + inst_count - 1]` must be a terminator (`TRAP`, `BR`, `BR_COND`, or `RET`).
5. **CFG `#transaction` Depth Consistency (`BAD_TX`)**:
   - Fixed-point dataflow over `[0 ..< inst_count]` starts with `entry_depth[0] = 0`:
     - `TX_BEGIN` requires `d < CTIR_MAX_TX_DEPTH (16)` and propagates `d + 1` to `pc + 1`.
     - `TX_COMMIT` and `TX_ABORT` require `d >= 1` and propagate `d - 1` to `pc + 1`.
     - `RET` requires `d == 0` (all active transactions must commit or abort before returning).
     - `TRAP` is valid at any transaction depth `d >= 0` (hard traps halt execution without committing or rolling back).
     - `BR` and `BR_COND` propagate `d` to their target PCs; if two CFG paths join at the same PC with distinct transaction depths $d_1 \ne d_2$, validation fails with `BAD_TX`.

---

## 4. Abstract Machine State & Totality

### 4.1 Machine Configuration (`CTIR_Machine`, `CTIR_VMState`)

A running `CTIR` abstract machine is a deterministic tuple

$$\Sigma = (\mathit{frames}, \mathit{regs}, \mathit{objs}, \mathit{words}, \mathit{tx\_frames}, \mathit{tx\_words}, \mathit{tx\_regs}, \sigma)$$

where $\sigma \in \text{CTIR\_VMState}$ tracks stack pointers, step counters, and terminal status:

- **Call stack (`frames[0 ..< frame_count]`)**: Active `CTIR_Frame.{ proc_id, pc, reg_base, mem_base, word_base, caller_dst }` records.
- **Register file (`regs[0 ..< reg_used]`)**: Contiguous `CTIR_Val` windows; frame $f$ owns `regs[f.reg_base ..< f.reg_base + p.reg_count]`.
- **Memory store (`objs[0 ..< obj_count]`, `words[0 ..< word_used]`)**:
  - External caller slices occupy `mem_id ∈ [0 ..< ext_slots.count]` at `words[0 ..< ext_word_count]`.
  - Frame-allocated local `CTIR_MemSlot` objects occupy `mem_id ∈ [f.mem_base ..< f.mem_base + p.mem_count]` with zero-initialized 64-bit element slots in `words`.
- **Transaction undo stack (`tx_frames[0 ..< tx_count]`, `tx_words`, `tx_regs`)**: Nested snapshots `CTIR_TxFrame.{ word_start, word_count, reg_start, reg_count }`.
- **Step counter & budget (`steps: u64`, `step_budget: u64`)**: Hard execution bound.
- **Execution status (`status: CTIR_Status`)**: `RUNNING (0)`, `OK (1)`, `TRAPPED (2)`, `STEP_BUDGET (3)`, or `INVALID (4)`.

### 4.2 Initial State Admission & Determinism / Totality Theorem

`CTIR_init_vm(m, vm, proc_id, args, ext_slots, ext_words, step_budget)` validates `m` via `CTIR_validate_module(m)`, checks that `args` match entry procedure `proc_id`'s parameter types and canonical bit masks (including valid slice provenance against `ext_slots`), copies `ext_words` into `vm.words`, zero-initializes entry frame locals and memory slots, and sets `status = RUNNING`. Any admission or arena-capacity violation sets `status = INVALID` and returns `false`.

**Theorem (Totality & Step Termination of `CTIR_step` and `CTIR_eval_proc`):**
1. If `vm.state[0].status != RUNNING`, `CTIR_step(m, vm)` is an idempotent no-op returning `vm.state[0].status`.
2. If `vm.state[0].steps >= vm.state[0].step_budget`, `CTIR_step(m, vm)` transitions immediately to `STEP_BUDGET` without executing the current instruction.
3. Otherwise, `CTIR_step(m, vm)` executes **at most one** instruction at top-of-stack `(f.proc_id, f.pc)`, increments `steps` by `1` on non-faulting transitions, and transitions to `RUNNING`, `OK(ret_val)`, `TRAPPED(trap, proc_id, pc)`, or `INVALID`.
4. Consequently, `CTIR_eval_proc(..., step_budget)` terminates in at most `step_budget + 1` calls to `CTIR_step` for every input, including infinite loops and mutually recursive procedures.

---

## 5. Small-Step Operational Rules (`CTIR_Op` `1..48`)

Let $f = \mathit{frames}[\mathit{frame\_count} - 1]$ be the active frame, $p = m.\mathit{procs}[f.\mathit{proc\_id}]$, $I = m.\mathit{insts}[p.\mathit{inst\_start} + f.\mathit{pc}]$, and $R[r] = \mathit{regs}[f.\mathit{reg\_base} + r]$. Unless an instruction is a control-flow transfer (`BR`, `BR_COND`, `CALL`, `RET`) or traps, $f.\mathit{pc}$ advances to $f.\mathit{pc} + 1$ and $\sigma.\mathit{steps}$ increments by $1$.

### 5.1 Constants & Move (`1..4`)

| Opcode | Code | Static Typing | Small-Step Transition |
| :--- | ---: | :--- | :--- |
| `CONST_INT` | `1` | `int(type)`, `(imm & mask(type)) == imm` | $R[\mathit{dst}] \leftarrow \text{Val}(\mathit{type}, \mathit{imm})$ |
| `CONST_BOOL` | `2` | `type == BOOL`, `imm <= 1` | $R[\mathit{dst}] \leftarrow \text{Val}(\text{BOOL}, \mathit{imm})$ |
| `CONST_F64` | `3` | `float(type)`, `(imm & mask(type)) == imm` | $R[\mathit{dst}] \leftarrow \text{Val}(\mathit{type}, \mathit{imm})$ |
| `MOV` | `4` | `valid(type)`, `reg_type(a) == type` | $R[\mathit{dst}] \leftarrow R[a]$ (copies scalar bits or full slice provenance tuple) |

### 5.2 Checked & Wrapping Fixed-Width Integer Operations (`5..16`)

Let $\llbracket v \rrbracket_T \in \mathbb{Z}$ denote the mathematical integer represented by canonical $w$-bit pattern $v$ under type $T$ ($[ -2^{w-1}, 2^{w-1} - 1 ]$ if signed, $[ 0, 2^w - 1 ]$ if unsigned), and $\text{wrap}_T(z) = z \bmod 2^w$.

| Opcode | Code | Static Typing | Small-Step Transition / Exact Trap Condition |
| :--- | ---: | :--- | :--- |
| `ADD_CHK` | `5` | `int(T)`, `T(a) == T(b) == T` | Let $z = \llbracket R[a] \rrbracket_T + \llbracket R[b] \rrbracket_T$. If $z \notin \text{Range}(T)$, **trap** `OVERFLOW_ADD`; else $R[\mathit{dst}] \leftarrow \text{wrap}_T(z)$. |
| `SUB_CHK` | `6` | `int(T)`, `T(a) == T(b) == T` | Let $z = \llbracket R[a] \rrbracket_T - \llbracket R[b] \rrbracket_T$. If $z \notin \text{Range}(T)$, **trap** `OVERFLOW_SUB`; else $R[\mathit{dst}] \leftarrow \text{wrap}_T(z)$. |
| `MUL_CHK` | `7` | `int(T)`, `T(a) == T(b) == T` | Let $z = \llbracket R[a] \rrbracket_T \cdot \llbracket R[b] \rrbracket_T$ (128-bit exact via `mul_wide`). If $z \notin \text{Range}(T)$, **trap** `OVERFLOW_MUL`; else $R[\mathit{dst}] \leftarrow \text{wrap}_T(z)$. |
| `NEG_CHK` | `8` | `int(T)`, `T(a) == T` | Let $z = -\llbracket R[a] \rrbracket_T$. If $z \notin \text{Range}(T)$ (i.e. signed `INT_MIN` or any non-zero unsigned value), **trap** `OVERFLOW_NEG`; else $R[\mathit{dst}] \leftarrow \text{wrap}_T(z)$. |
| `ADD_WRAP` | `9` | `int(T)`, `T(a) == T(b) == T` | $R[\mathit{dst}] \leftarrow \text{wrap}_T(\llbracket R[a] \rrbracket_T + \llbracket R[b] \rrbracket_T)$ (never traps). |
| `SUB_WRAP` | `10` | `int(T)`, `T(a) == T(b) == T` | $R[\mathit{dst}] \leftarrow \text{wrap}_T(\llbracket R[a] \rrbracket_T - \llbracket R[b] \rrbracket_T)$ (never traps). |
| `MUL_WRAP` | `11` | `int(T)`, `T(a) == T(b) == T` | $R[\mathit{dst}] \leftarrow \text{wrap}_T(\llbracket R[a] \rrbracket_T \cdot \llbracket R[b] \rrbracket_T)$ (never traps). |
| `NEG_WRAP` | `12` | `int(T)`, `T(a) == T` | $R[\mathit{dst}] \leftarrow \text{wrap}_T(-\llbracket R[a] \rrbracket_T)$ (never traps; `NEG_WRAP(INT_MIN) == INT_MIN`). |
| `DIV` | `13` | `int(T)`, `T(a) == T(b) == T` | If $\llbracket R[b] \rrbracket_T = 0$, **trap** `DIV_BY_ZERO`. Else let $q = \text{trunc}_0(\llbracket R[a] \rrbracket_T / \llbracket R[b] \rrbracket_T)$. If $q \notin \text{Range}(T)$ (signed `INT_MIN / -1`), **trap** `OVERFLOW_DIV`; else $R[\mathit{dst}] \leftarrow \text{wrap}_T(q)$. |
| `REM` | `14` | `int(T)`, `T(a) == T(b) == T` | If $\llbracket R[b] \rrbracket_T = 0$, **trap** `REM_BY_ZERO`. Else let $r = \llbracket R[a] \rrbracket_T - \text{trunc}_0(\llbracket R[a] \rrbracket_T / \llbracket R[b] \rrbracket_T) \cdot \llbracket R[b] \rrbracket_T$. Never overflows (`INT_MIN % -1 == 0`); $R[\mathit{dst}] \leftarrow \text{wrap}_T(r)$. |
| `SHL` | `15` | `int(T)`, `T(a) == T(b) == T` | Let $s = \llbracket R[b] \rrbracket_T$. If $s < 0$ or $s \ge w$, **trap** `SHIFT_OUT_OF_RANGE`; else $R[\mathit{dst}] \leftarrow (R[a].\mathit{bits} \ll s) \mathbin{\&} \text{mask}(w)$. |
| `SHR` | `16` | `int(T)`, `T(a) == T(b) == T` | Let $s = \llbracket R[b] \rrbracket_T$. If $s < 0$ or $s \ge w$, **trap** `SHIFT_OUT_OF_RANGE`; else arithmetic right shift if `signed(T)` and logical right shift if `!signed(T)`. |

### 5.3 Bitwise, Boolean & Conditional Select (`17..22`)

| Opcode | Code | Static Typing | Small-Step Transition |
| :--- | ---: | :--- | :--- |
| `BIT_AND` | `17` | `int(T)`, `T(a) == T(b) == T` | $R[\mathit{dst}] \leftarrow (R[a].\mathit{bits} \mathbin{\&} R[b].\mathit{bits}) \mathbin{\&} \text{mask}(w)$ |
| `BIT_OR` | `18` | `int(T)`, `T(a) == T(b) == T` | $R[\mathit{dst}] \leftarrow (R[a].\mathit{bits} \mathbin{|} R[b].\mathit{bits}) \mathbin{\&} \text{mask}(w)$ |
| `BIT_XOR` | `19` | `int(T)`, `T(a) == T(b) == T` | $R[\mathit{dst}] \leftarrow (R[a].\mathit{bits} \oplus R[b].\mathit{bits}) \mathbin{\&} \text{mask}(w)$ |
| `BIT_NOT` | `20` | `int(T)`, `T(a) == T` | $R[\mathit{dst}] \leftarrow (\neg R[a].\mathit{bits}) \mathbin{\&} \text{mask}(w)$ |
| `BOOL_NOT` | `21` | `T == BOOL`, `T(a) == BOOL` | $R[\mathit{dst}] \leftarrow \text{Val}(\text{BOOL}, 1 - R[a].\mathit{bits})$ |
| `SELECT` | `22` | `valid(T)`, `T(a) == BOOL`, `T(b) == T(c) == T` | $R[\mathit{dst}] \leftarrow \text{if } R[a].\mathit{bits} \ne 0 \text{ then } R[b] \text{ else } R[c]$ (eager select over already-evaluated values, including `SLICE` provenance). |

### 5.4 Strict IEEE-754 Floating-Point Operations (`23..28`)

All `F32` (binary32, 8-bit exponent, 23-bit fraction, bias 127) and `F64` (binary64, 11-bit exponent, 52-bit fraction, bias 1023) instructions execute with **strict IEEE-754-2019 round-to-nearest-ties-to-even (RNE)**, gradual underflow (subnormals), signed zero preservation, and deterministic quiet canonical NaN (`0x7fc00000` for `F32`, `0x7ff8000000000000` for `F64`), never trapping on `±0.0`, `±Inf`, or `NaN`:

| Opcode | Code | Static Typing | Small-Step Transition |
| :--- | ---: | :--- | :--- |
| `FADD` | `23` | `float(T)`, `T(a) == T(b) == T` | IEEE-754 RNE sum (`-0.0 + -0.0 = -0.0`; `x + (-x) = +0.0`; `(+Inf) + (-Inf) = qNaN`). |
| `FSUB` | `24` | `float(T)`, `T(a) == T(b) == T` | Equivalent to `FADD(a, FNEG(b))`. |
| `FMUL` | `25` | `float(T)`, `T(a) == T(b) == T` | IEEE-754 RNE product with XOR sign (`0 * Inf = qNaN`). |
| `FDIV` | `26` | `float(T)`, `T(a) == T(b) == T` | IEEE-754 RNE quotient with XOR sign (`0 / 0 = qNaN`, `Inf / Inf = qNaN`, finite `/ ±0.0 = ±Inf`, never traps). |
| `FNEG` | `27` | `float(T)`, `T(a) == T` | Flips IEEE sign bit `1 << (w - 1)` verbatim (preserving payload bits on NaNs and flipping `+0.0 <-> -0.0`). |
| `FCMP` | `28` | `T == BOOL`, `float(T(a))`, `T(a) == T(b)`, `imm <= 5` | `CTIR_FCmpPred` (`0=EQ, 1=NE, 2=LT, 3=LE, 4=GT, 5=GE`): `-0.0 == +0.0` is `true`; if either operand is `NaN`, `NE` yields `true` and `EQ, LT, LE, GT, GE` yield `false`. |

### 5.5 Integer Comparisons & Numeric Casts (`29..34`)

| Opcode | Code | Static Typing | Small-Step Transition / Exact Trap Condition |
| :--- | ---: | :--- | :--- |
| `CMP_EQ` | `29` | `T == BOOL`, `(int(U) \|\| U == BOOL)`, `T(a) == T(b) == U` | $R[\mathit{dst}] \leftarrow (R[a].\mathit{bits} == R[b].\mathit{bits})$ |
| `CMP_NE` | `30` | `T == BOOL`, `(int(U) \|\| U == BOOL)`, `T(a) == T(b) == U` | $R[\mathit{dst}] \leftarrow (R[a].\mathit{bits} \ne R[b].\mathit{bits})$ |
| `CMP_LT` | `31` | `T == BOOL`, `int(U)`, `T(a) == T(b) == U` | $R[\mathit{dst}] \leftarrow (\llbracket R[a] \rrbracket_U < \llbracket R[b] \rrbracket_U)$ |
| `CMP_LE` | `32` | `T == BOOL`, `int(U)`, `T(a) == T(b) == U` | $R[\mathit{dst}] \leftarrow (\llbracket R[a] \rrbracket_U \le \llbracket R[b] \rrbracket_U)$ |
| `CAST_CHK` | `33` | `number(T)`, `number(T(a))` | Checked numeric conversion (Section 7.3); **traps** `CAST_OUT_OF_RANGE` on out-of-range int/float, `NaN -> int`, `±Inf -> int`, or finite `F64 -> F32` overflow to `±Inf`. |
| `CAST_TRUNC` | `34` | `int(T)`, `int(T(a))` | Low-bit reinterpretation: sign-extends $R[a]$ from source width if `signed(T(a))`, zero-extends if `!signed(T(a))`, then masks to $\text{mask}(w_T)$ (never traps). |

### 5.6 Provenance-Checked Slice Operations (`35..39`)

| Opcode | Code | Static Typing | Small-Step Transition / Exact Trap Condition |
| :--- | ---: | :--- | :--- |
| `SLICE_MAKE` | `35` | `T == SLICE`, `0 <= a < p.mem_count` | Let $\mathit{mid} = f.\mathit{mem\_base} + a$ and $O = \mathit{objs}[\mathit{mid}]$. Produces `SLICE(mid, 0, O.len, O.elem_type, O.read_only)`. |
| `SLICE_LEN` | `36` | `T == S64`, `T(a) == SLICE` | $R[\mathit{dst}] \leftarrow \text{Val}(\text{S64}, R[a].\mathit{len})$. |
| `SLICE_LOAD` | `37` | `scalar(T)`, `T(a) == SLICE`, `T(b) == S64` | Let $i = \llbracket R[b] \rrbracket_{\text{S64}}$. If $R[a].\mathit{elem\_tag} \ne T$ (or invalid `mem_id`), status $\leftarrow$ `INVALID`. If $i < 0 \lor i \ge R[a].\mathit{len}$, **trap** `INDEX_OUT_OF_BOUNDS`. Else $R[\mathit{dst}] \leftarrow \text{Val}(T, \mathit{words}[O.\mathit{word\_start} + R[a].\mathit{offset} + i] \mathbin{\&} \text{mask}(T))$. |
| `SLICE_STORE` | `38` | `T == VOID`, `dst == -1`, `T(a) == SLICE`, `T(b) == S64`, `scalar(T(c))` | Let $i = \llbracket R[b] \rrbracket_{\text{S64}}$. If $R[a].\mathit{read\_only} \lor O.\mathit{read\_only} \lor R[a].\mathit{elem\_tag} \ne T(c)$, status $\leftarrow$ `INVALID`. If $i < 0 \lor i \ge R[a].\mathit{len}$, **trap** `INDEX_OUT_OF_BOUNDS`. Else $\mathit{words}[O.\mathit{word\_start} + R[a].\mathit{offset} + i] \leftarrow R[c].\mathit{bits} \mathbin{\&} \text{mask}(T(c))$. |
| `SLICE_SUB` | `39` | `T == SLICE`, `T(a) == SLICE`, `T(b) == T(c) == S64` | Let $\mathit{lo} = \llbracket R[b] \rrbracket_{\text{S64}}, \mathit{hi} = \llbracket R[c] \rrbracket_{\text{S64}}$. If $\mathit{lo} < 0 \lor \mathit{hi} < \mathit{lo} \lor \mathit{hi} > R[a].\mathit{len}$, **trap** `SLICE_OUT_OF_BOUNDS`. Else produces `SLICE(R[a].mem_id, R[a].offset + lo, hi - lo, R[a].elem_tag, R[a].read_only)`. |

### 5.7 `#transaction` Undo Frames (`40..42`)

| Opcode | Code | Static Typing | Small-Step Transition |
| :--- | ---: | :--- | :--- |
| `TX_BEGIN` | `40` | `T == VOID`, `dst == -1` | Pushes `CTIR_TxFrame` snapshotting `words[0 ..< word_used]` into `tx_words` and `regs[0 ..< reg_used]` into `tx_regs`. |
| `TX_COMMIT` | `41` | `T == VOID`, `dst == -1` | Pops top `CTIR_TxFrame` and reclaims its `tx_words` / `tx_regs` window, keeping all live register and memory mutations. |
| `TX_ABORT` | `42` | `T == VOID`, `dst == -1`, `a == -1 \|\| 0 <= a < reg_count` | Optionally saves carrier $v_{\text{keep}} = R[a]$ (when $a \ge 0$), pops top `CTIR_TxFrame`, restores `words[0 ..< snap.word_count]` and `regs[0 ..< snap.reg_count]` from the snapshot, and if $a \ge 0$ writes $R[a] \leftarrow v_{\text{keep}}$. |

### 5.8 Explicit Traps, Branches & Procedure Calls (`43..48`)

| Opcode | Code | Static Typing | Small-Step Transition |
| :--- | ---: | :--- | :--- |
| `TRAP` | `43` | `T == VOID`, `dst == -1`, `1 <= imm <= 13` | Halts immediately with `status = TRAPPED`, `trap = cast(CTIR_TrapKind) imm`, `trap_proc = f.proc_id`, `trap_pc = f.pc`. |
| `ASSERT` | `44` | `T == VOID`, `dst == -1`, `T(a) == BOOL` | If $R[a].\mathit{bits} == 0$, **traps** `ASSERT_FAILED` at `(f.proc_id, f.pc)`; else advances $f.\mathit{pc}$. |
| `BR` | `45` | `T == VOID`, `dst == -1`, `0 <= b < inst_count` | Sets $f.\mathit{pc} \leftarrow b$. |
| `BR_COND` | `46` | `T == VOID`, `dst == -1`, `T(a) == BOOL`, `0 <= b, c < inst_count` | Sets $f.\mathit{pc} \leftarrow \text{if } R[a].\mathit{bits} \ne 0 \text{ then } b \text{ else } c$. |
| `CALL` | `47` | `0 <= a < procs.count`, `T == callee.ret_type`, `c == callee.param_count` | Allocates callee register window and zero-initialized frame `CTIR_MemSlot` objects, copies argument registers `call_args[b ..< b + c]` into callee parameters `0 ..< c`, advances caller $f.\mathit{pc} \leftarrow f.\mathit{pc} + 1$, and pushes callee frame at `pc = 0`. |
| `RET` | `48` | `T == VOID`, `dst == -1`, `(VOID ? a == -1 : T(a) == ret_type)` | Captures return value $v_{\text{ret}}$ (`VOID` or $R[a]$), reclaims callee `regs`, `objs`, and `words` back to `(f.reg_base, f.mem_base, f.word_base)`, pops frame $f$, and either finishes with `status = OK, ret_val = v_ret` (if `frame_count == 0`) or writes $v_{\text{ret}}$ to `caller_dst` (when `caller_dst >= 0`). |

---

## 6. Evaluation Order, Short-Circuiting & Trap Ordering

Coax's left-to-right evaluation and trap ordering are preserved structurally by `CTIR_lower_expr` and `CTIR_lower_stmt` in `coax/lib/compiler/ctir/lower.coax`:

1. **Left-to-Right Eager Operands**:
   - In `EXPR_BINARY(op, lhs, rhs)`, `lhs` is lowered completely before `rhs`. If `lhs` traps (e.g. `(1 / 0) + arr[99]`), `DIV_BY_ZERO` fires before `arr[99]` is evaluated.
   - In `EXPR_SELECT(cond, t, f)`, `EXPR_SLICE_SUB(s, lo, hi)`, `STMT_SLICE_STORE(s, idx, val)`, `STMT_FOR_RANGE(var, lo, hi, body)`, and `EXPR_CALL(callee, args[0..<k])`, operands are lowered strictly in source left-to-right order.
2. **Short-Circuit Control Flow vs Eager `SELECT`**:
   - **`a && b` (`EXPR_AND`)**: Lowers `a`, emits `BR_COND(ra, rhs_bb, false_bb)`. When `ra == false`, `b` is never executed and any trap inside `b` is suppressed.
   - **`a || b` (`EXPR_OR`)**: Lowers `a`, emits `BR_COND(ra, true_bb, rhs_bb)`. When `ra == true`, `b` is never executed and any trap inside `b` is suppressed.
   - **`ifx c then t else e` (`EXPR_IFX`)**: Lowers `c`, emits `BR_COND(rc, then_bb, else_bb)`, evaluating **only** the selected branch, whereas `EXPR_SELECT` evaluates both `t` and `f` before `SELECT`.
3. **Trap-Before-Side-Effect Invariant**:
   - Every trapping instruction checks its trap condition **before** mutating `regs`, `words`, or `frames`. On `TRAPPED`, `vm.words[0 ..< ext_words.count]` reflects every memory write committed prior to `trap_pc` and **zero** writes from `trap_pc` or later instructions.

---

## 7. Numeric Corner Laws & `#ref_of` Fast-Math Tolerances

### 7.1 Division vs Remainder at `INT_MIN / -1`

For every signed width $w \in \{8, 16, 32, 64\}$ with $\text{INT\_MIN} = -2^{w-1}$:
- `DIV(INT_MIN, -1)` **traps** with `OVERFLOW_DIV` because $+2^{w-1} \notin [-2^{w-1}, 2^{w-1}-1]$.
- `REM(INT_MIN, -1)` **succeeds** and produces `0` without trapping (matching `spec.md` §9, `eval.cpp`, and `emit_c.cpp` where `INT_MIN % -1` is guarded prior to hardware `idiv`/`sdiv`).

### 7.2 Checked Shift Counts `[0, w)`

Unlike C/LLVM (where `sh >= w` or `sh < 0` produces `poison`) and hardware ISAs (`x86_64` masks shift counts by `31`/`63`; `arm64` masks by `w - 1`), `CTIR` `SHL` and `SHR` require $0 \le \llbracket R[b] \rrbracket_T < w$ and trap with `SHIFT_OUT_OF_RANGE` otherwise. Note that for signed types (`S8..S64`), negative shift counts trap cleanly; for `S8`/`U8`, `8` traps (`w = 8`).

### 7.3 Checked vs Truncating Numeric Casts (`CAST_CHK` vs `CAST_TRUNC`)

- **`int -> int` (`CAST_CHK`)**: Succeeds iff $\llbracket R[a] \rrbracket_{\text{src}} \in \text{Range}(\text{dst})$; otherwise traps `CAST_OUT_OF_RANGE`.
- **`int -> float` (`CAST_CHK`)**: Exact integer value rounded to `F32`/`F64` under IEEE-754 RNE (every 64-bit integer fits within finite `F32` max $\approx 3.4028 \times 10^{38}$).
- **`float -> int` (`CAST_CHK`)**:
  - `NaN` and `±Inf` always trap `CAST_OUT_OF_RANGE`.
  - Finite floats **truncate toward zero** first ($z = \text{trunc}_0(x)$), then check $z \in \text{Range}(\text{dst})$. Consequently, `CAST_CHK(U8, -0.5) == 0` succeeds, whereas `CAST_CHK(U8, -1.0)` traps `CAST_OUT_OF_RANGE`.
- **`F32 -> F64` (`CAST_CHK`)**: Exact value preservation (`±0.0 -> ±0.0`, subnormals normalize cleanly, `±Inf -> ±Inf`, `NaN -> canonical F64 qNaN`).
- **`F64 -> F32` (`CAST_CHK`)**:
  - `±Inf -> ±Inf` and `NaN -> canonical F32 qNaN` succeed.
  - Finite `F64` values round under RNE to `F32` (including gradual underflow to `F32` subnormals and `±0.0`); if RNE rounding overflows binary32's finite range ($|x| \ge 2^{128} \cdot (1 - 2^{-25})$), `CAST_CHK` **traps** `CAST_OUT_OF_RANGE` (matching `eval.cpp` and `emit_c.cpp`).

### 7.4 Strict IEEE-754 vs `#ref_of` Relaxed Fast-Math Equivalence

1. **Default & `#authority;` Strict Profile (`ulp = 0`)**:
   - `CTIR_vals_equal(expected, actual)` requires identical `CTIR_TypeTag`, bit-identical `bits` for finite floats and signed zeros (`+0.0` bits `0x0` $\ne$ `-0.0` bits `0x8000...`), and treats all quiet/signaling NaN bit patterns of the same width as equivalent (`ua.special == 2 && ub.special == 2`).
   - Backend emitters must disable FMA contraction (`fp contract(off)`), reciprocal approximations, and flush-to-zero unless explicitly opted out.
2. **Non-`#authority;` `#ref_of` GPU/SIMD Tolerance Profile (`E0714`–`E0716`)**:
   - Specialized kernels annotated `#ref_of(scalar_proc, ulp = K, abs_tol = A, rel_tol = R)` refine `scalar_proc`'s `CTIR` denotation under `rt_close_f32` / `rt_close_f64` (`coax/lib/compute/ref_twin.coax`):
     - `-0.0` and `+0.0` are equivalent (`ulp_diff == 0`),
     - `NaN` matches `NaN` and `+Inf` matches `+Inf` / `-Inf` matches `-Inf`,
     - Finite outputs $y_{\text{target}}, y_{\text{ctir}}$ satisfy $\text{ulp}(y_{\text{target}}, y_{\text{ctir}}) \le K \lor |y_{\text{target}} - y_{\text{ctir}}| \le \max(A, R \cdot |y_{\text{ctir}}|)$.

---

## 8. Slice Provenance & Memory Safety Invariants

Every `SLICE` value in `CTIR` carries a 5-tuple `(mem_id, offset, len, elem_tag, read_only)`:

1. **Provenance Containment Invariant**:
   For every reachable `SLICE` register in a validated `CTIR` execution:
   $$0 \le \mathit{mem\_id} < \sigma.\mathit{obj\_count}, \quad 0 \le \mathit{offset} \le \mathit{offset} + \mathit{len} \le \mathit{objs}[\mathit{mem\_id}].\mathit{len},$$
   $$\mathit{elem\_tag} = \mathit{objs}[\mathit{mem\_id}].\mathit{elem\_type}, \quad \mathit{objs}[\mathit{mem\_id}].\mathit{read\_only} \implies \mathit{read\_only}.$$
   - *Base cases*: Verified at entry by `CTIR_init_vm` for caller slices and established at `offset = 0, len = O.len` by `SLICE_MAKE`.
   - *Inductive step*: `SLICE_SUB(s, lo, hi)` checks $0 \le \mathit{lo} \le \mathit{hi} \le s.\mathit{len}$ (trapping `SLICE_OUT_OF_BOUNDS` otherwise) and forms `(s.mem_id, s.offset + lo, hi - lo, s.elem_tag, s.read_only)`, preserving containment by transitivity: $s.\mathit{offset} + \mathit{hi} \le s.\mathit{offset} + s.\mathit{len} \le O.\mathit{len}$.
2. **Spatial Bounds Safety**:
   `SLICE_LOAD` and `SLICE_STORE` check $0 \le i < s.\mathit{len}$ before computing physical word index $O.\mathit{word\_start} + s.\mathit{offset} + i$. By containment, $O.\mathit{word\_start} \le O.\mathit{word\_start} + s.\mathit{offset} + i < O.\mathit{word\_start} + O.\mathit{len}$, so no valid slice access can ever cross into another `CTIR_MemObj`.
3. **Temporal Stack Safety**:
   `RET` reclaims `objs[f.mem_base ..< obj_count]` and `words[f.word_base ..< word_used]`. Coax's static escape checker (`E0383` in `coax/lib/compiler/borrow-summary.coax`) rejects returning or storing a slice derived from a local frame allocation; if a hand-crafted `CTIR` module ever attempts to dereference a reclaimed `mem_id >= obj_count`, `CTIR_step` deterministically halts with `status = INVALID`.

---

## 9. `#transaction` Snapshot, Commit & Abort Laws

`TX_BEGIN`, `TX_COMMIT`, and `TX_ABORT(keep_reg)` mechanize Coax's `#transaction` block semantics (`coax/lib/compiler/transaction-runtime.coax`):

1. **Commit Transparency Law**:
   If statement $S$ executes from state $(\mathit{regs}_0, \mathit{words}_0)$ to $(\mathit{regs}_1, \mathit{words}_1)$ without aborting or trapping, then `TX_BEGIN; S; TX_COMMIT` transitions $(\mathit{regs}_0, \mathit{words}_0) \to (\mathit{regs}_1, \mathit{words}_1)$ with identical `tx_count`.
2. **Abort Rollback Law**:
   If `TX_BEGIN` executes at state $(\mathit{regs}_0, \mathit{words}_0)$ and $S$ mutates arbitrary caller slices, local frame slots, and local registers before reaching `TX_ABORT(r)`, then:
   - for all $w \in [0 ..< |\mathit{words}_0|]$, $\mathit{words}[w] = \mathit{words}_0[w]$,
   - for all registers $k \ne r$ in $[0 ..< |\mathit{regs}_0|]$, $\mathit{regs}[k] = \mathit{regs}_0[k]$, and
   - if $r \ge 0$, $R[r]$ retains the post-$S$ error/null return value computed immediately before `TX_ABORT(r)`.
3. **Nested Transaction Composition Law**:
   - `TX_BEGIN₁; S₁; TX_BEGIN₂; S₂; TX_COMMIT₂; S₃; TX_ABORT₁`: `TX_COMMIT₂` discards snapshot 2 while retaining $S_2$'s writes inside transaction 1; `TX_ABORT₁` subsequently rolls back **both** $S_1$, $S_2$, and $S_3$ to snapshot 1.
   - `TX_BEGIN₁; S₁; TX_BEGIN₂; S₂; TX_ABORT₂; S₃; TX_COMMIT₁`: `TX_ABORT₂` rolls back $S_2$ to the post-$S_1$ state while preserving $S_1$, and `TX_COMMIT₁` commits $S_1 ; S_3$.
4. **Structured Return Unwinding (`STMT_RETURN` in `lower.coax`)**:
   At transaction nesting depth $d = \mathit{tx\_depth}$:
   - Normal success return (`imm == 0`, e.g. `return ok(v)` or value return) evaluates `ret_reg`, emits $d$ `TX_COMMIT` instructions, and emits `RET(ret_reg)`.
   - Failure return (`imm != 0`, i.e. `return err(e)` on `Result(T, E)` or `return null` on `?T`) evaluates `ret_reg`, emits $d$ `TX_ABORT(ret_reg)` instructions rolling back all $d$ enclosing transactions while carrying `ret_reg`, and emits `RET(ret_reg)`.
5. **Hard Traps Never Commit or Silently Roll Back**:
   Unchecked traps (`DIV_BY_ZERO`, `OVERFLOW_*`, `INDEX_OUT_OF_BOUNDS`, `ASSERT_FAILED`) inside a `#transaction` halt immediately with `status = TRAPPED`, matching runtime process abort semantics.

---

## 10. Target Refinement Relation (`CTIR ⊑ Target`) & `coax verify-codegen`

### 10.1 Formal Refinement Relation

For a validated `CTIR` procedure $P$ and a compiled target artifact $P_T$ (`T ∈ {llvm, arm64, x86_64, ptx, spirv}`), **$P_T$ refines $P$ ($P \sqsubseteq P_T$)** iff for every well-typed input tuple $(\vec{a}, \mathit{mem}_{\text{in}})$ satisfying `CTIR_init_vm` preconditions and not exhausting `STEP_BUDGET`:

1. **Zero Target Undefined Behavior**:
   Executing $P_T(\vec{a}, \mathit{mem}_{\text{in}})$ triggers **zero** target-level UB (no LLVM `poison` branching/memory use, no signed C overflow, no out-of-range hardware shift UB, no out-of-bounds memory read/write, no uninitialized register read).
2. **Defined-Outcome Equivalence (`status == OK`)**:
   Whenever `CTIR_eval_proc(P, a, mem_in) == OK(v_ctir)` with post-memory $\mathit{mem}_{\text{ctir}}$:
   - $P_T(\vec{a}, \mathit{mem}_{\text{in}})$ terminates normally (without trapping) with $(v_T, \mathit{mem}_T)$,
   - Under strict mode (all integer/boolean/slice procedures, all `#authority;` procedures, and default float procedures), `CTIR_equiv_outcomes(OK(v_ctir), OK(v_T), mem_ctir, mem_T) == true` (bit-exact `v_T`, bit-exact `mem_T`, NaN-class equivalence),
   - Under an explicit `#ref_of(..., ulp, abs_tol, rel_tol)` tolerance, floating-point outputs satisfy Section 7.4 within the declared `(ulp, abs_tol, rel_tol)` bound and all integer/boolean outputs match bit-for-bit.
3. **Trap Preservation & `#no_traps` Discharge (`status == TRAPPED`)**:
   Whenever `CTIR_eval_proc(P, a, mem_in) == TRAPPED(k, proc_id, pc)` with pre-trap memory $\mathit{mem}_{\text{pre}}$:
   - If $P$ is **not** proven trap-free (`#no_traps` not discharged), $P_T(\vec{a}, \mathit{mem}_{\text{in}})$ must invoke the target trap handler (`coax_trap` on CPU targets; kernel trap/abort status flag on device targets) with trap kind $k$ **before** performing any observable memory write beyond $\mathit{mem}_{\text{pre}}$.
   - If the checker statically proves `#no_traps` on $P$, the translation validator adds a **proof obligation** asserting $\neg \exists (\vec{a}, \mathit{mem}_{\text{in}}).\; \text{CTIR}(P) = \text{TRAPPED}$; any counterexample raises **`E0720`** (unsound `#no_traps` elision!).

### 10.2 Per-Backend Refinement Obligations

| Target | Lowered Artifact | Key Translation-Validation Obligations Checked Against `CTIR` |
| :--- | :--- | :--- |
| **`llvm`** | Clang/LLVM IR (`-O0` & `-O2`) | `ADD_CHK`/`SUB_CHK`/`MUL_CHK` `@llvm.sadd.with.overflow.*` / `@llvm.uadd.with.overflow.*` match `CTIR_ExactInt`; `Narrow` 32-bit unsigned index pass introduces zero wraparound mismatch; `versioned_for` loop guards dominate unchecked loads/stores; no `nsw`/`nuw` `poison` leaks on `*_WRAP` or guarded shifts. |
| **`arm64`** | AArch64 machine blocks (`adds`/`subs`/`smull`/`sdiv`/`lsrv`/`csel`/`fadd`) | Hardware `sdiv` (`INT_MIN / -1 == INT_MIN` without trapping in hardware!) is preceded by explicit `OVERFLOW_DIV` guard; hardware `lslv`/`asrv` modulo-`w` shift masking is preceded by `[0, w)` `SHIFT_OUT_OF_RANGE` guard; `fcvtzs`/`fcvtzu` saturation vs `CAST_OUT_OF_RANGE` trap matches Section 7.3. |
| **`x86_64`** | SysV AMD64 machine blocks (`add`/`jo`/`imul`/`idiv`/`shl`/`cmov`/`vaddss`) | Hardware `idiv` `#DE` fault on `INT_MIN % -1` is bypassed in `REM` so `INT_MIN % -1 == 0` never faults; `cl & 31`/`63` shift masking is preceded by `[0, w)` guard; SSE/AVX MXCSR RNE mode matches `CTIR` IEEE-754 bit-exact semantics. |
| **`ptx`** | NVIDIA PTX (`emit_cuda`: `add.s32`, `mad.lo`, `setp`, `selp`, `dp4a.s32.s32`, `cvt.rn.f32.f64`) | 32-bit `Narrow` index arithmetic matches 64-bit `SLICE_LOAD`/`SLICE_STORE` offsets; PTX shift clamping (`shl.b32` clamps `>= 32` to `0`) is guarded in checked mode; `rn` rounding modifiers are present on `add.rn.f32`/`mul.rn.f32`/`div.rn.f32` unless `#ref_of` tolerance is declared. |
| **`spirv`** | Vulkan SPIR-V (`coax/lib/compiler/spirv.coax`: `OpIAdd`, `OpSLessThan`, `OpSelect`, `OpAccessChain`) | Structured control-flow merge headers (`OpSelectionMerge`, `OpLoopMerge`) preserve `BR_COND` short-circuiting and loop exit conditions; storage-buffer `OpAccessChain` indices obey `SLICE` bounds; explicit two's-complement bit-width masks match `CTIR`. |

### 10.3 Verification Diagnostics (`E0720`, `E0721`)

- **`E0720` (`CTIR` operational semantics divergence)**: Emitted whenever three-way differential lockstep verification (`Evaluator == CTIR == Native C11`) observes a return value, memory write, or trap-kind divergence between `CTIR_eval_proc` and the tree evaluator or lowered C11 binary, or when a procedure declared `#no_traps` can trap in `CTIR`.
- **`E0721` (`CTIR` translation validation refinement failure)**: Emitted by `coax verify-codegen` whenever symbolic `QF_AUFBV` + `egraph` refinement checking (`TV_verify_refinement` / `TVP_verify_ptx` / `TVS_verify_spirv`) or target validation discovers concrete inputs $(\vec{a}, \mathit{mem}_{\text{in}})$ violating $P \sqsubseteq P_T$ across `llvm`, `arm64`, `x86_64`, `ptx`, or `spirv` (reporting the exact concrete counterexample inputs and diverging instruction/basic block).

---

## 11. Exported C Interface (`#export_c`)

All `CTIR` procedures carry the `CTIR_` prefix so `#load "ctir/lower.coax";` composes into `coax/lib/compiler/compiler.coax` with zero symbol collisions:

```c
/* ir.coax — Types, predicates & static CFG/#transaction validator */
_Bool CTIR_type_valid(coax_t_CTIR_TypeTag t);
_Bool CTIR_type_is_int(coax_t_CTIR_TypeTag t);
_Bool CTIR_type_is_signed(coax_t_CTIR_TypeTag t);
_Bool CTIR_type_is_float(coax_t_CTIR_TypeTag t);
_Bool CTIR_type_is_number(coax_t_CTIR_TypeTag t);
_Bool CTIR_type_is_scalar(coax_t_CTIR_TypeTag t);
uint32_t CTIR_type_bits(coax_t_CTIR_TypeTag t);
uint64_t CTIR_width_mask(uint32_t bits);
_Bool CTIR_is_terminator(coax_t_CTIR_Op op);
coax_string CTIR_op_name(coax_t_CTIR_Op op);
coax_string CTIR_trap_text(coax_t_CTIR_TrapKind trap);
coax_t_CTIR_Validation CTIR_validate_proc(coax_t_CTIR_Module m, int64_t proc_id);
coax_t_CTIR_Validation CTIR_validate_module(coax_t_CTIR_Module m);

/* semantics.coax — Value constructors, small-step VM & bounded evaluator */
coax_t_CTIR_Val CTIR_val_int(coax_t_CTIR_TypeTag t, uint64_t raw);
coax_t_CTIR_Val CTIR_val_bool(_Bool b);
coax_t_CTIR_Val CTIR_val_float(coax_t_CTIR_TypeTag t, uint64_t bits);
coax_t_CTIR_Val CTIR_val_slice(int64_t mem_id, int64_t offset, int64_t slice_len,
                               coax_t_CTIR_TypeTag elem_tag, _Bool read_only);
_Bool CTIR_init_vm(coax_t_CTIR_Module m, coax_t_CTIR_Machine vm, int64_t proc_id,
                   coax_rv_t_CTIR_Val args, coax_rv_t_CTIR_MemSlot ext_slots,
                   coax_rv_u64 ext_words, uint64_t step_budget);
coax_t_CTIR_Status CTIR_step(coax_t_CTIR_Module m, coax_t_CTIR_Machine vm);
coax_t_CTIR_Outcome CTIR_eval_proc(coax_t_CTIR_Module m, int64_t proc_id,
                                   coax_rv_t_CTIR_Val args,
                                   coax_rv_t_CTIR_MemSlot ext_slots,
                                   coax_v_u64 ext_words, uint64_t step_budget);

/* lower.coax — Builder, structured AST lowering & lockstep outcome equivalence */
_Bool CTIR_builder_init(coax_t_CTIR_Builder b);
int64_t CTIR_begin_proc(coax_t_CTIR_Builder b, coax_t_CTIR_TypeTag ret_type,
                        coax_rv_t_CTIR_TypeTag params);
int64_t CTIR_alloc_reg(coax_t_CTIR_Builder b, coax_t_CTIR_TypeTag t);
int64_t CTIR_alloc_mem(coax_t_CTIR_Builder b, coax_t_CTIR_TypeTag elem_type,
                       int64_t slot_len, _Bool read_only);
int64_t CTIR_cur_pc(coax_t_CTIR_Builder b);
int64_t CTIR_emit(coax_t_CTIR_Builder b, coax_t_CTIR_Inst ins);
int64_t CTIR_emit_call(coax_t_CTIR_Builder b, int64_t callee_id,
                       coax_t_CTIR_TypeTag ret_type, int64_t dst, coax_rv_s64 args);
_Bool CTIR_patch_br(coax_t_CTIR_Builder b, int64_t br_pc, int64_t target_pc);
_Bool CTIR_patch_br_cond(coax_t_CTIR_Builder b, int64_t br_pc, int64_t true_pc, int64_t false_pc);
_Bool CTIR_end_proc(coax_t_CTIR_Builder b);
coax_t_CTIR_Module CTIR_built_module(coax_t_CTIR_Builder b);
int64_t CTIR_lower_expr(coax_t_CTIR_Builder b, coax_rv_t_CTIR_TreeNode nodes,
                        coax_rv_s64 arg_nodes, int64_t node_id);
_Bool CTIR_lower_stmt(coax_t_CTIR_Builder b, coax_rv_t_CTIR_TreeNode nodes,
                      coax_rv_s64 arg_nodes, int64_t node_id, int64_t tx_depth);
int64_t CTIR_lower_proc(coax_t_CTIR_Builder b, coax_t_CTIR_TypeTag ret_type,
                        coax_rv_t_CTIR_TypeTag params, coax_rv_t_CTIR_TypeTag locals,
                        coax_rv_t_CTIR_MemSlot mem_decls, coax_rv_t_CTIR_TreeNode nodes,
                        coax_rv_s64 arg_nodes, int64_t root_stmt);
_Bool CTIR_vals_equal(coax_t_CTIR_Val a, coax_t_CTIR_Val b);
_Bool CTIR_equiv_outcomes(coax_t_CTIR_Outcome expected, coax_t_CTIR_Outcome actual,
                          coax_rv_u64 expected_mem, coax_rv_u64 actual_mem);
```

---

## 12. Verification Gate

```sh
COAX_NATIVE_CHECKS=compare ./coax/bin/coax test coax/lib/compiler/ctir/lower.coax --library
./coax/bin/coax mutate coax/lib/compiler/ctir/ir.coax --root-only --library --jobs 2
./coax/bin/coax mutate coax/lib/compiler/ctir/semantics.coax --root-only --library --jobs 2
./coax/bin/coax mutate coax/lib/compiler/ctir/lower.coax --root-only --library --jobs 2
```
