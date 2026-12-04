# Semantic profiles, version 1

Coax 0.25.0 separates runtime arithmetic, native optimization, `BUILD_DEBUG`
source selection and native source debugging. The checked policy is
[`lib/compiler/profiles.coax`](lib/compiler/profiles.coax). This version preserves
the previous defaults; it does not migrate existing applications to new profiles.

| Choice | No flags | Legacy `--release` | Explicit override |
| --- | --- | --- | --- |
| Runtime integers | checked | wrapping | `--arithmetic checked\|wrapping` |
| Native optimization | `-O0` | `-O2` | `--opt 0\|1\|2\|3` |
| `BUILD_DEBUG` | true | false | `--build-profile development\|release` |
| Native source debugging | on | off | `--debug-info` / `--no-debug-info` |

Explicit choices win regardless of where `--release` appears. Changing one axis
does not change the others. Native debugging defaults apply to `run`, `build` and
`lib`; plain C emission still needs an explicit debugging request. `--source-map`
implies debugging and refuses an explicit `--no-debug-info`. Repeated or invalid
axis choices refuse compilation.

`--opt` is accepted only by `run`, `build` and `lib`, which invoke the C compiler.
Arithmetic and build-profile choices apply to source commands, including checks,
headers and GPU source emission. Debugging options apply to native commands and
`c`. Proto generation has no runtime profile. GPU source flags select existing
lowering; they supply no new device qualification.

Native optimization 1 or more also versions loops in the emitted C. When
every index of a `for` loop is affine in the loop's counters (integer
literals and constants, unchanged locals, `.count`, `+ - *` and division by
a positive literal), the loop first checks each index's whole range once,
in exact integer arithmetic. If every range is inside its array or view, a
copy of the loop without per-element checks runs; otherwise the checked loop
runs, so a trap happens at the same element as before. `-O0` output has no
versioned loops, so the bootstrap seeds are unchanged.

Runtime wrapping selects wrapping addition, subtraction, multiplication and
negation. Bounds, casts, shifts and division retain their checks. Compile-time
evaluation, `#run`, `#test` and `#forall` remain checked under every runtime
profile. Authority checks remain mandatory. One loaded graph has one profile.
A separately compiled C/foreign callee keeps its own arithmetic; the caller's
flags do not rewrite it. ABI compatibility does not establish semantic
interchangeability, and there is no general mixed-object linker enforcement.

## Optional artifact report

`--profile-report FILE` writes a standalone JSON report. Its schema version is
1; the timing, dependency and debugger-map schemas are unchanged. Ordinary
emission has no new banner or metadata without this option.

| Field | Meaning |
| --- | --- |
| `schema_version`, `compiler`, `command`, `backend` | Report version and producing command/compiler |
| `runtime_arithmetic`, `interpreter_arithmetic` | Selected runtime mode and the always-checked evaluator |
| `build_profile`, `debug_info`, `selected_optimization_level` | Independent effective selections |
| `profile_identity` | Version-1 selection identity described below |
| `native_optimization_flag` | Flag passed to a started native compiler, or null |
| `sources`, `descriptors` | Paths and SHA-256 hashes of consumed input bytes |
| `emitted_sha256` | Exact emitted text hash, or null when nothing was emitted |
| `artifact_sha256` | Native output hash, emitted text hash, or null when no artifact exists |
| `success`, `exit_status` | Observed command outcome |

Source hashes use retained physical-unit bytes; descriptor hashes use the bytes
consumed by the importer. The existing Coax SHA-256 implementation hashes inputs
and outputs. A native run's executable is hashed before execution and temporary
cleanup. A failed frontend or compiler start cannot claim applied optimization.
`check`, `test` and `mutate` have no emitted artifact.

Report destinations must be distinct from input files and generated outputs,
including aliases and native intermediate files. No report is written when the
complete input graph could not be read and admitted. A report after an admitted
graph fails typechecking records that failure with null artifact hashes. These
observations do not lock files against concurrent modification or prove program
correctness. Build-only stage0 refuses profile reports.

The selection identity is an injective encoding of the resolved axes:

`arithmetic + 2*optimization + 8*development + 16*debug_info + 32*native_command`

Here checked arithmetic is 0, wrapping is 1, and booleans are 0 or 1. Its meaning
is scoped to this policy version. It is not a declaration identity, artifact
digest or ABI identity. Mutation fingerprints bind this selection even when
different profiles produce identical source trees and mutation sites.

Future cache keys must include the effective profile, compiler and toolchain
identities, target and full source/descriptor content. A bare selection integer
or file path is insufficient. This release supplies observations for that work;
it does not supply a semantic build cache.

## Conformance scope and migration

The focused native vectors compare checked and wrapping behavior at `O0`/`O2`,
including overflow, checked edges, evaluation order, cleanup and float bits.
Actual driver arguments and artifact hashes are checked across `O0` through
`O3`; authority and compile-time failures remain failures.

Decimal vectors preserve the existing binary64-then-binary32 path. For example,
`1.0000000596046448f32` currently becomes binary32 bits `0x3f800000` through a
binary64 midpoint. Direct decimal-to-binary32 rounding remains a separate
design/migration question. This release does not silently change that behavior.
Arbitrary native check executables and wider backend conformance remain separate
roadmap gates. See [`tests/semantic_profiles.py`](tests/semantic_profiles.py).

## Freestanding C11 (`--freestanding`, `--no-float`) and Restricted eBPF C (`--bpf`)

- **`coax c FILE.coax --freestanding [--no-float]`**: emits ISO C11 freestanding output using only `<stddef.h>`, `<stdint.h>`, and `<stdbool.h>`, routing runtime traps to `extern _Noreturn void coax_os_trap(const char *file, int32_t line, const char *what)`. Refuses `print(...)`, `#transaction`, and (with `--no-float`) floating-point types/literals/operations with `E0708`.
- **`coax c FILE.coax --bpf`** (also admitted by `coax check FILE.coax --bpf`): compiles restricted Coax policy units into Clang `-target bpf -O2 -g -c` C for Linux 6.18+ `sched_ext` (`SEC("struct_ops/...")`) and `lsm/bpf` (`SEC("lsm/...")`).
  - **Directives**:
    - `#bpf_license "GPL";` (optional at file scope; defaults to `"GPL"` under `--bpf` and emits `char _license[] SEC("license") = "...";`).
    - `#bpf_sec("section_name")` on a concrete non-foreign procedure emits `SEC("section_name")` with the Coax procedure's exact C symbol name (e.g., `#bpf_sec("struct_ops/oa_select_cpu")`, `#bpf_sec("lsm/file_open")`).
    - `#foreign #bpf_helper(ID)` (numeric Linux BPF helper ID `1..1024`) emits `static RET (* const name)(...) = (RET (*)(...))ID;` so Clang lowers calls directly to `call ID` with zero undefined symbols.
    - `#foreign #bpf_helper("kfunc")` (or bare `#foreign #bpf_helper`) emits an `extern` kfunc prototype resolved by libbpf at load time.
  - **Check-time verifier enforcement**:
    - `E0708`: no floating-point types, literals, or operations.
    - `E0709`: no direct or mutual recursion.
    - `E0710`: no unbounded loops (`while`, runtime-bounded `for i: 0..<n`, and `for x: slice` are refused; use constant-bounded `for i: 0..<N` or `for x: fixed_array`).
    - `E0711`: no heap allocation or dynamic memory (`#transaction`, `print(...)`, `#effects(allocates)`, and runtime `string` values are refused).
    - `E0712`: static stack frame budget `<= 512` bytes per function (including inlined helpers).
    - `E0713`: only `#pure` / `#effects(reads, writes, traps)` on BPF procedures and whitelisted `#foreign #bpf_helper` declarations whose effects stay within `foreign, reads, writes, traps`; uninitialized locals (`= ---`) and `> 5` parameters on `#bpf_sec` / `#bpf_helper` are refused.
  - **Fail-closed traps**: bounds, arithmetic, cast, sum-tag, and `#assert` traps lower to a verifier-safe fail-closed early return (`-1` for signed integers, `0` for unsigned/enums, `false` for `bool`, zero-value for aggregates) with zero `abort()`, zero `__builtin_trap()`, and zero undefined external symbols.

## Scoped `#lease` Blocks (S3a)

```coax
#lease view read = adapter_acquire_read(buf) release adapter_release_read(buf) {
  sum := checksum(view);
}

#lease dst write = adapter_acquire_write(buf) release adapter_release_write(buf) {
  dst[0] = 42;
}
```

- Entering `#lease` evaluates `<acquire_expr>` (must produce a view `[] T` or `[] const T`; `read` coerces to `[] const T`, `write` requires writable `[] T`) and binds the immutable scoped view `<binding>`.
- Exiting via normal fallthrough, `return`, `break`, `continue`, or `try` propagation always runs `<release_expr>` deterministically once (after any inner `defer`s).
- Compile-time refusal codes: `E0990` (invalid `#lease` form/acquire type), `E0991` (leased view, subslice, alias, or record escapes the block), `E0992` (write through a `read` lease or reassigning the lease binding), `E0993` (in-block release, requeue/conflicting call, direct target mutation, or conflicting nested `#lease`).

