# GPU Compute Codegen & Stdlib Primitives (`Metal 4` & `CUDA`)

Status: **Proposed (`OpenAgentsInc/coax#4`)**, 2026-12-04.
Baseline compiler audited: `coax0 0.53.0` (`07d2f5b`).

## Purpose

`coax` synthesizes both Apple Metal Shading Language (`--metal`) and NVIDIA CUDA C++ / PTX (`--cuda`) from single-source Coax procedures while preserving deterministic CPU `#test` and `#forall` verification. Inspecting compiled `applegpu_g17s` AIR/LLVM IR and NVIDIA `sm_89` PTX/SASS (`ptxas -v`, `cuobjdump --dump-resource-usage`) on quantized matrix-vector and matrix-matrix compute kernels identified **seven minimal, general compiler and `coax/lib/compute/` upgrades (`< 350` LOC total)** that eliminate inner-loop bounds-check branches, unlock hardware `FMA` / `dp4a` / warp-butterfly / `128-bit` vector loads, cut CUDA integer register pressure in half, and extend Metal 4 `matmul2d` block-quantized streaming — with zero external runtime dependencies.

Tracking issue: [`OpenAgentsInc/coax#4`](https://github.com/OpenAgentsInc/coax/issues/4).

---

## Measured Codegen Bottlenecks in `coax0 0.53.0`

| # | Compiler / Stdlib Site | Observed MSL / PTX Symptom | Hardware Cost |
| :--- | :--- | :--- | :--- |
| 1 | `Emitter::versioned_for` (`coax/src/emit_c.cpp:3979`) | Disabled on `device()`, emitting `80–400+` per-element `coax_index` / `coax_err` conditional branches inside inner `for` loops even under `--release`. | Prevents LLVM/NVVM loop vectorization (`uint4`/`float4`) and inflates branch units. |
| 2 | Metal/CUDA math qualifiers (`coax/src/emit_c.cpp:2025`) | MSL lacks `#pragma METAL fp contract(fast)` under `MTLMathModeSafe` (`0` `fma` instructions in LLVM IR) and emits `precise::exp` / `precise::sqrt` in non-`strict` compute procedures. | Doubles FP32 multiply-add instruction issue (`fmul` + `fadd`) on Apple GPUs. |
| 3 | `coax/lib/compute/{mma,apple}.coax` | No `dp4a` 4-way INT8 dot-product, warp-butterfly `__shfl_xor_sync`, hardware `f16 -> f32`, or `128-bit` read-only `uint4` load intrinsics. | Forces scalar byte unpacking and shared-memory reductions (`+2 KB` smem, extra `__syncthreads()` barriers, `4×` math instructions). |
| 4 | `CU_group_size` (`coax/lib/compiler/compute.coax:279-282`) | Rejects warp primitives (`cu_mma_bf16_16x8x16`) inside uniform `for thread: 0..<T` blocks even when `T` is a multiple of `32`. | Blocks multi-warp shared-memory Tensor Core GEMMs and multi-warp shuffle reductions. |
| 5 | `struct Narrow` (`coax/src/emit_c.cpp`) | Runs on Metal (`_n32`) with `NARROW_BOUND = 1 << 20`, but not on `emit_cuda`. | Uses 64-bit integer index registers on CUDA (`2×` address VGPRs) and drops Metal slices `> 1M` elements back to 64-bit math. |
| 6 | Slice pointer emission & barrier emission (`coax/src/emit_c.cpp:3620-3763`, `11439`) | Immutable slice parameters (`[]T`) omit `__restrict__`; adjacent helper calls emit back-to-back `__syncthreads()` / `threadgroup_barrier` pairs. | Blocks compiler invariant-load hoisting across stores and doubles barrier stalls. |
| 7 | `METAL_TENSOR_RUNTIME` (`coax/src/emit_c.cpp:10620`, `apple.coax`) | Provides `am_matmul_q8s_bf16` (`matmul2d` at `15.2 TFLOP/s`), but lacks `Q4_K` and `Q6_K` block-streaming `matmul2d` companions. | Forces `Q4_K`/`Q6_K` prefill kernels onto legacy M1 `simdgroup_float8x8` (`2.8–6.6 TFLOP/s`). |

---

## Specification of the Seven Upgrades

### 1. `--release` GPU `versioned_for` Slice-Bounds Hoisting (`coax/src/emit_c.cpp`)

When `--release` is active on `device()` targets, allow `Emitter::versioned_for` to emit a single loop-entry bounds guard for affine slice indexing (`base + stride * i` over `i: lo..<hi`) and emit unchecked pointer indexing inside the versioned fast loop body. Default checked builds retain per-access trap diagnostics.

### 2. Fast-Contract GPU Math Profile (`coax/src/emit_c.cpp`)

- Emit `#pragma METAL fp contract(fast)` at the top of generated Metal compute translation units when `--release` / `COAX_METAL_FAST_MATH` is enabled, excluding `#authority` and `strict` procedures.
- Omit `precise::` on `exp` and `sqrt` in non-`#authority` / non-`strict` GPU compute procedures so hardware SFU instructions are selected.

### 3. General CUDA & Metal Compute Intrinsics (`coax/lib/compute/{mma,apple}.coax`, `coax/src/compute.cpp`, `coax/src/emit_c.cpp`)

Every intrinsic below ships with a bit-exact pure-Coax CPU fallback so `#test` and `#forall` run identically on the host CPU without a GPU:

- **`cu_dp4a(a: u32, b: u32, acc: s32) -> s32`:**
  - CUDA lowering: inline PTX `asm("dp4a.s32.s32 %0, %1, %2, %3;" : "=r"(out) : "r"(a), "r"(b), "r"(acc));` (zero `<sm_61_intrinsics.h>` header dependency; compiles cleanly in both driver-JIT `.ptxb` across `sm_75..sm_120` and NVRTC).
  - CPU semantics: `acc + sum_{k=0..3} s32(s8((a >> (8*k)) & 0xff)) * s32(s8((b >> (8*k)) & 0xff))`.
- **`cu_shfl_xor_f32(v: f32, mask: u32) -> f32` & `cu_shfl_xor_s32(v: s32, mask: u32) -> s32`:**
  - CUDA lowering: `__shfl_xor_sync(0xffffffffu, v, mask, 32)`.
- **`cu_f16_to_f32(h: u32) -> f32` & `cu_f16_pair_to_f32(h2: u32, lo: &f32, hi: &f32)`:**
  - CUDA lowering: inline PTX `cvt.f32.f16` (replacing multi-branch software IEEE bit extraction).
- **`cu_ldg_u32x4(src: []u32, idx4: int, dst: &[4]u32)` & `am_load_u32x4(src: []u32, idx4: int, dst: &[4]u32)`:**
  - Bounds check `idx4 >= 0` and `(idx4 + 1) * 4 <= src.count` (hoistable under `--release`), lowering to 16-byte aligned `__ldg(reinterpret_cast<const uint4*>(...))` on CUDA and `*(reinterpret_cast<device const uint4*>(...))` on Metal.

### 4. Multi-Warp `for thread: 0..<T` Admission (`coax/lib/compiler/compute.coax`)

Relax `CU_group_size` so warp-synchronous intrinsics (`cu_mma_bf16_16x8x16`, `cu_shfl_xor_*`) are admitted inside `for thread: 0..<T` whenever `T > 0` and `T % 32 == 0` and the call site is not nested inside a thread-divergent conditional.

### 5. 32-Bit `Narrow` Pass in `emit_cuda` & `NARROW_BOUND = 1 << 30` (`coax/src/emit_c.cpp`)

Run `struct Narrow` on `emit_cuda` alongside `emit_metal`, and raise `NARROW_BOUND` from `1 << 20` (`1,048,576`) to `1 << 30` (`1,073,741,824`) so large buffer offsets (`<= 1B` elements) lower to 32-bit unsigned arithmetic with zero signed-overflow UB.

### 6. Read-Only `__restrict__` Slice Pointers & Adjacent Barrier Elision (`coax/src/emit_c.cpp`)

- Because Coax's borrow checker statically guarantees immutable slice parameters (`[]T`) never alias mutable slice parameters (`&[]T` / `&[N]T`), emit `device const T * __restrict__` (MSL) and `const T * __restrict__` (CUDA) on read-only kernel slice descriptors.
- Elide consecutive identical workgroup barrier statements (`__syncthreads()` / `threadgroup_barrier(mem_flags::mem_threadgroup)`) when no memory-writing statements intervene.

### 7. Metal 4 `matmul2d` Block-Quantized `BF16` Streaming (`coax/lib/compute/apple.coax`, `coax/src/emit_c.cpp`)

Extend `METAL_TENSOR_RUNTIME` (`tensor_inline::matmul2d` with `relaxed_precision = true`) with `am_matmul_q4k_bf16` and `am_matmul_q6k_bf16` matching `am_matmul_q8s_bf16`'s cooperative threadgroup tile interface and CPU `#test` reference checks.

### 8. `#ref_of(...)` Scalar-Reference Twins & Differential Boundary Harness (`coax/src/ref_of.cpp`, `coax/lib/compute/ref_twin.coax`, `#22`)

Specialized Metal 4, CUDA, and SIMD kernels pair directly with a pure, portable scalar Coax specification via `#ref_of`:

```jai
tiled_i8xi4_gpu :: (
    item: int, rows: int, cols: int, tokens: int, has_dmin: int,
    w_qs: []u8, w_ds: []u16, w_mn: []u16,
    x_qs: []s8, x_ds: []u16, x_sum: []f32,
    out: []f32
)
    #export_c
    #effects(reads, writes, traps)
    #ref_of(tiled_i8xi4_scalar_ref, ulp = 8, abs_tol = 1e-4, rel_tol = 1e-4)
{
    // Tiled cooperative shared-memory / tensor-op GPU kernel body
}
```

- **Static signature, purity & fast-math admission (`E0714`–`E0716`):**
  - `E0714` enforces exact parameter count, types, slice mutability (`[]T` vs `[] const T`), and return type parity between the specialized procedure and `scalar_proc`, rejects unknown/self/chained `#ref_of`, and rejects floating-point tolerances on integer/boolean-only procedures.
  - `E0715` requires `scalar_proc` to remain transitively pure and portable within `#effects(computes, reads, writes, traps)` (refusing `#foreign`, `print` I/O, `clock`, `= ---`, `#transaction`, `#lease`, and target device primitives).
  - `E0716` defaults equivalence to **bit-exact** (`ulp = 0, abs_tol = 0, rel_tol = 0`), and requires an explicit tolerance (`ulp`, `abs_tol`, and/or `rel_tol`) whenever a floating-point `#ref_of` procedure compiles under a relaxed `--release` GPU profile (`coax cuda --release` / `coax metal-compute --release`) or transitively invokes non-IEEE-ordered tensor/MMA accumulation primitives.
- **Evaluator `#run` delegation & automatic `#test`/`#forall` shadow verification:**
  - Compile-time `#run` constant evaluation delegates `#ref_of` calls to `scalar_proc` (tracked in `DeclHashTable` interface/body hashes and cutoff manifests).
  - During `coax test` and `#authority` checks (both evaluator and native C check binaries), every call to a `#ref_of` procedure automatically shadow-executes `scalar_proc` on cloned `[]T` slices and traps (`E0406`) with exact `(param[index] | return, actual, expected_ref, abs_err, ulp_err)` coordinates on divergence.
  - Device targets (`coax metal-compute`, `coax cuda`, `coax spirv`, `coax wgsl`) emit the specialized kernel body without constraining `scalar_proc` to the GPU subset.
- **Adversarial shape, ULP & poisoned canary library (`coax/lib/compute/ref_twin.coax`):**
  - `rt_ulp_diff_f32` / `rt_ulp_diff_f64`, `rt_close_f32` / `rt_close_f64`, and `rt_diff_f32` implement signed-zero-equivalent (`-0.0 == +0.0`), NaN-parity IEEE-754 ULP distance and first-mismatch coordinates.
  - `rt_canary_fill_f32` / `rt_canary_check_f32` and `rt_canary_fill_s32` / `rt_canary_check_s32` surround active slices with position-tagged poison words (`0xce5a5a5a ^ (idx & 255)`) to catch 1-element head underwrites and tail overwrites on both CPU and GPU buffers.
  - `rt_tail_dim` (`1, 2, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 195`) and `rt_adv_{s8,u4_pair,f16_scale,f32}` exercise tail-tile remainders, `T = 1` broadcast vs `T > 1`, and quantization corners (`-128`/`127`, `0`/`15`, `-8`/`7`, subnormals, signed zero).

---

## Verification Gate

```sh
./build.sh
./coax/bin/coax test coax/lib/compute/ref_twin.coax --library
./coax/bin/coax mutate coax/lib/compute/ref_twin.coax --library
./coax/bin/coax test coax/lib/compute/mma.coax --library
./coax/bin/coax test coax/lib/compute/apple.coax --library
python3 coax/tests/ref_of.py -v
./coax/tests/run.sh --only packages sources serve provenance release
bash books/coax/check-examples.sh
python3 books/coax/check-structure.py
python3 books/coax/capability-claims.py
coax/web/tool.sh tools-check
scripts/coax-release.sh --check --binary coax/bin/coax
```
