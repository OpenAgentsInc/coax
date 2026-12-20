# Checked-source effect inventory

`coax deps FILE --effects [--proc NAME]` emits `coax.effects.v1`: a conservative
inspection of concrete, resolved checked procedures and their syntactically
reachable callees. It is an R11 prerequisite, not complete transitive-effect
enforcement, an allocation/blocking proof, or `#bounded` admission. The
[qualification record](../docs/verification/coax-effects-inventory-2026-10-31.md)
retains the actual compiler, consumer reports and verification scope.

```shell
coax/bin/coax deps psionic/lib/robotics/panda-control.coax --effects --proc pc_step
coax/bin/coax deps metaverse/engine/cam/camera.coax --effects --proc metaverse_orbit_follow
```

Coax owns effect classification, reachable closure, cycle detection and witness
selection in `lib/compiler/effects.coax`. Native `src/effects.cpp` observes
resolved call targets, arithmetic trap facts, operation kinds, borrowed access
bases and physical source locations, and formats JSON. It does not search source
text for calls or substitute a second effect-policy implementation.

Each procedure row names its concrete instance key and declaration, a may-effect
mask, reachable procedure count, reachable recursion, and one witness for each
reported effect. The witness gives a shortest breadth-first call path, breaking
ties by observed source-edge order, and its terminal operation's source location.
Generic instances participate with their actual bindings. Uninstantiated template
bodies are counted separately and contribute no runtime call edges. Loaded units
keep their physical paths. Every source's SHA-256 binds the inspection to its
actual Coax bytes. Descriptor/schema inputs remain a separate provenance
obligation; this is not a hermetic build receipt. Local numeric procedure indices are not stable cross-build IDs.

The inventory includes both sides of branches, all `defer` bodies and reachable
error paths, without proving their feasibility. Frozen compile-time values do
not retain their former computation as a runtime call. Recursive graphs are
reported, not executed. This pass does not infer iteration bounds.

| Bit | Meaning |
| --- | --- |
| 1 | Host I/O may occur: source printing or current native fatal-trap logging |
| 2 | A foreign procedure is reachable |
| 4 | Effects/resources remain unknown or unqualified |
| 8 | An always-on language trap, or checked integer overflow, may occur |
| 16 | Referenced storage may be read through a borrowed base or iteration |
| 32 | Referenced storage may be written through a borrowed base |
| 64 | Math-intrinsic implementation resources are unqualified |
| 128 | Uninitialized storage is declared; definite assignment is not established |
| 256 | An address-overlap observation is reachable |

Unknown obligations remain explicit. Foreign calls can allocate, block, read
clocks/random sources or access arbitrary regions; none is presumed absent.
Math and byte intrinsics currently retain resource obligations. Returning a
borrowed value retains a lifetime obligation. Borrowed reads/writes do not
establish region identity, disjointness, an exact byte range or nonescape.
A zero mask for a scalar-only procedure is **not** a general resource proof.

`--arithmetic wrapping` suppresses conditional integer-overflow sites only.
Division, indexing, narrowing and explicit assertions retain their always-on
trap obligations. The current native trap helper flushes/prints before aborting;
those paths cannot be silently called nonblocking. No foreign-effect declarations
or trusted resource exemptions are introduced by this pass.

The report modes `--effects`, `--trust`, `--stack`, `--lowering`, `--declarations` and `--modules`
are mutually exclusive. `--proc` selects all concrete instances with that authored
name; their instance keys and physical declarations distinguish them. Missing
names and malformed/oversized graphs fail without publishing a partial JSON
report. Default inspection includes checks as separate concrete roots, as well
as product procedures; the ordinary frontend still validates the input program.

The Coax graph policy admits at most 4,096 procedures, 65,536 edges and 65,536 sites,
with `procedures * (edges + sites) <= 16,777,216` per root. Caller-owned parent,
edge, queue, indegree and nine-entry witness spans must be valid and disjoint.
Invalid facts or short/overlapping spans leave outputs unchanged. These are
inspection work limits, not target runtime stack or real-time guarantees.

Focused verification is in `tests/effects.py` and `tests/effects-native.c`.
The independent native oracle uses Floyd-Warshall reachability, enumerates
simple paths for shortest witnesses, and identifies cycles by transitive closure,
where the Coax implementation uses BFS and topological removal. It compares
247 graphs/refusals across debug, release and ASan+UBSan and checks atomic refusal
and spare tails. CLI checks cover foreign/defer closure, concrete generic calls,
loaded-source provenance, profile-dependent traps, borrowed access/returns,
frozen compile-time calls, recursion and report-option refusal. No unrelated
compiler, original-model or earlier robotics mutation gate is required.

```shell
COAX_TEST_COMPILER=/path/to/current/compiler python3 coax/tests/effects.py EffectsCLI
COAX_EFFECTS_RECORD_DIR=/tmp/new-effects-native \
  python3 coax/tests/effects.py PolicyNative
```

R11 still needs reviewed foreign summaries, allocation/blocking/clock/random and
atomic/region semantics, alias and escape reasoning, broader supported procedure
forms and declared-versus-observed resource evidence. R14's target-lowered stack
bounds and `#stack_bound(BYTES)` enforcement are implemented below (`coax.stack.v1`);
visible loop bounds, caller-owned scratch lifetimes and error-path treatment remain
before a full `#bounded` contract may be admitted. Units, frames, typed clocks and
multirate schedules remain separate compiler work.

## Enforced source contracts (0.52)

`#effects` bounds the transitive source capabilities of each declared procedure;
exports, foreign declarations and authority procedures require a bound. This is
separate from the conservative resource inventory above, whose v1 schema remains
unchanged. Unknown source operations require every capability; foreign summaries
remain trusted. [checked-state.md](checked-state.md#effects) specifies admission,
capabilities, witnesses, transaction restrictions and the initial migration.

## Trusted computing base & axiom manifest (`coax.trust.v1`)

`coax deps FILE --trust [--proc NAME]` emits `coax.trust.v1`: a deterministic,
sorted JSON manifest of the Trusted Computing Base (TCB) and opted-in assumptions
transitively reachable from the selected concrete root procedure(s).

```shell
coax/bin/coax deps coax/lib/nostr/sov/custody.coax --library --trust
coax/bin/coax deps coax/lib/nostr/sov/custody.coax --library --trust --proc sov_custody_admit
```

`--trust` reuses `EffectFacts` and `EF_trace` (`lib/compiler/effects.coax`) over
the resolved concrete call graph, including concrete generic instances and
`defer` cleanup bodies, while excluding uninstantiated generic templates,
compile-time `#run` constants and unreachable `#foreign` declarations in loaded
libraries. It is mutually exclusive with `--effects`, `--lowering`,
`--declarations` and `--modules`; missing `--proc` targets and malformed or
oversized graphs fail with a non-zero exit status and zero partial `stdout`.

When `--proc NAME` is given, `roots` selects every concrete procedure (and
concrete generic instance) matching `NAME`. Otherwise, `roots` selects `main`
(when not `--library`) and entry-unit `#export_c` / `#bpf_sec` procedures,
falling back to all concrete non-`#foreign`, non-check procedures in the entry
unit for pure Coax libraries (or loaded exports/procedures for `#load`-only
facade units).

Each `coax.trust.v1` document contains:

- `schema`: `"coax.trust.v1"`.
- `compiler`: `{ "version": "coax0 ...", "sha256": "<64-hex>|null" }`, binding
  the manifest to the exact `coax0` release and executable SHA-256.
- `profile`: `{ "arithmetic": "checked" | "wrapping" }`.
- `roots`: sorted concrete root descriptors (`name`, `instance_key`,
  `declaration` `{unit, line, column}`, `generic_instance`, `export_c`,
  `authority`, declared `effects`, `reachable_procedures`,
  `reachable_recursion`).
- `sources`: loaded physical units sorted by canonical `path`, with `sha256`,
  `authority`, `module` owner (`null` when unowned) and `arithmetic` mode.
- `foreign_assumptions`: sorted unique `#foreign` declarations transitively
  reachable from `roots`, each recording `name`, `declaration`
  `{unit, line, column}`, resolved Coax `signature`, declared `effects`,
  `stack_bound_bytes` (`int|null` from `#stack_bound(BYTES)`), sorted declared
  `syscalls` (`[string]` from `#syscalls(...)`), and shortest breadth-first
  `witness_path` (`[root_name, ..., foreign_name]`).
- `allowed_syscalls_union`: sorted deduplicated union of all `syscalls` across
  reachable `foreign_assumptions`.
- `unsafe_blocks`: `[]` (reserved in schema v1 for reachable `#unsafe` blocks).
- `arithmetic_exemptions`: reachable physical units operating under
  `--arithmetic wrapping` (`unit`, `arithmetic`, sorted reachable `procedures`,
  and suppressed conditional `overflow_sites` count; `[]` under `checked`).
- `equivalent_mutants`: physical `// mutant: equivalent` line comments within the
  authored `[loc..end]` span of reachable `#authority` procedures (ignoring
  string literals and block comments), sorted by `(unit, line)` with `unit`,
  `line`, `procedure`, trimmed `reason` and `has_reason` (`false` when the
  exemption gives no explanation).
- `summary`: `{ "root_count", "reachable_procedures", "authority_procedures",
  "foreign_count", "unsafe_count", "wrapping_units",
  "equivalent_mutant_count" }`.

For pure `#authority` policy modules (such as `coax/lib/nostr/sov/custody.coax`),
verifying `foreign_count == 0`, `unsafe_count == 0` and `wrapping_units == 0`
confirms in a single deterministic check that the reachable closure links zero
foreign C symbols and suppresses zero checked-arithmetic traps. Focused tests
live in `coax/tests/trust.py`.

## R14 target-lowered stack bounds (`coax.stack.v1` & `#stack_bound`)

`coax deps FILE --stack [--proc NAME] [--release]` emits `coax.stack.v1`: a
deterministic worst-case target-ABI stack report compiled from the lowered C11
translation unit via `$COAX_CC -c -fstack-usage` (`-O0` debug by default, `-O2`
with `--release`) joined against the concrete resolved call graph (including
monomorphized generic instances, inline `defer` cleanup locals, `#requires` /
`#ensures` contract wrappers, and runtime trap/init/transaction C helpers).

```shell
coax/bin/coax deps app.coax --stack
coax/bin/coax deps app.coax --stack --proc control_tick --release
```

Procedures and `#foreign` declarations may declare `#stack_bound(BYTES)` with a
non-negative 64-bit integer byte limit:

```jai
clock_read_ns :: () -> u64 #foreign #effects(foreign, clock) #stack_bound(256);

control_tick :: (state: [] ControlState) #effects(reads, writes, traps) #stack_bound(16384) {
  // ...
}
```

- On a `#foreign` declaration, `#stack_bound(BYTES)` records a trusted native
  stack summary (surfaced as `stack_bound_bytes` in `coax.trust.v1`; when C11
  `#requires` / `#ensures` contracts wrap a `#foreign` symbol, the wrapper frame
  from `-fstack-usage` is added to `BYTES`).
- On a Coax procedure (including concrete generic specializations), `coax build`,
  `coax lib`, `coax run` and `coax deps --stack` verify under the active target
  and optimization profile that the transitive call closure is acyclic, contains
  zero `dynamic` stack frames (`alloca` / VLAs), reaches no `#foreign`
  declaration lacking `#stack_bound`, and satisfies `max_total_bytes <= BYTES` —
  refusing with `E0949` and the exact offending witness call chain with
  per-frame byte counts.

Each `coax.stack.v1` document contains:

- `schema`: `"coax.stack.v1"`.
- `compiler`: `{ "version": "coax0 ...", "sha256": "<64-hex>|null" }`.
- `cc`: `{ "command", "version", "profile": "debug" | "release", "opt_flag" }`.
- `target`: target triple reported by `$COAX_CC -dumpmachine`.
- `roots`: sorted concrete root descriptors (`proc`, `instance_key`, `c_symbol`,
  `file`, `line`, `declared_stack_bound`, `status` in `"bounded"` |
  `"recursive"` | `"dynamic_frame"` | `"foreign_unbounded"`, `self_bytes`,
  `max_total_bytes`, `within_bound`, `unbounded_reason`, and `witness_chain`
  entries `{proc, c_symbol, kind, file, line, self_bytes, cumulative_bytes}`).
- `summary`: `{ "root_count", "bounded_count", "recursive_count",
  "dynamic_frame_count", "foreign_unbounded_count", "violated_bound_count" }`.

Focused tests live in `coax/tests/stack_bound.py`.

## Kernel-enforced syscall & capability confinement (`#syscalls`, `coax.sandbox.v1`, `capabilities.coax`)

Host `#foreign` boundary declarations may state their exact OS syscall footprint
with `#syscalls(name1, name2, ...)` (or `#syscalls()` for pure user-space C/SIMD
helpers that invoke zero syscalls), validated against the `#authority;` canonical
syscall table in `lib/compiler/syscalls.coax` (`linux-x86_64`, `linux-aarch64`,
`darwin-arm64`):

```jai
#boundary;
oa_read_exact :: (fd: s32, buf: [] u8) -> s64
  #foreign
  #effects(foreign, io, writes)
  #stack_bound(128)
  #syscalls(read, pread64);
```

- Unknown, duplicate, misplaced (non-`#foreign` or device), or target-incompatible
  syscall identifiers fail with `E0718` (use `--sandbox-target linux-x86_64 |
  linux-aarch64 | darwin-arm64` to check single-ABI compatibility explicitly).
- Under `--emit-sandbox DIR`, `--lock-syscalls`, or `#sandbox_strict;`, any
  transitively reachable `#foreign` declaration lacking `#syscalls(...)` fails
  closed with `E0717` and its shortest witness call path.
- `--emit-sandbox DIR` synthesizes three deterministic confinement artifacts from
  the verified `coax.trust.v1` closure:
  1. `<stem>.sandbox.json` (`coax.sandbox.v1`): `trust_manifest_sha256`,
     `allowed_syscalls_union`, capability summary, and per-architecture baseline
     and effective syscall numbers.
  2. `<stem>.seccomp.h`: self-contained C11 confinement header installing Linux
     `prctl(PR_SET_NO_NEW_PRIVS, 1)` + `seccomp(SECCOMP_SET_MODE_FILTER,
     SECCOMP_FILTER_FLAG_TSYNC, ...)` classic `sock_filter` programs (checking
     `AUDIT_ARCH_X86_64` / `AUDIT_ARCH_AARCH64` first, whitelisting only
     `allowed_syscalls_union` plus baseline C11 exit/futex/sigreturn/heap
     primitives, blocking `O_WRONLY`/`O_RDWR` on `open`/`openat` when write
     capabilities are unreachable and blocking `PROT_EXEC` on `mmap`/`mprotect`
     unless executable mappings are permitted, in either strict
     `SECCOMP_RET_KILL_PROCESS` or server/trap `SECCOMP_RET_ERRNO(EPERM)` mode),
     paired with a Landlock ABI v3+ directory-FD confinement helper
     (`coax_landlock_confine_fds` / `coax_landlock_confine_paths`, rejecting
     `/proc/self/mem`) and macOS `sandbox_init_with_parameters` entry
     (`coax_sandbox_enter` / `coax_sandbox_enter_with_config`).
  3. `<stem>.sb`: deterministic macOS `(version 1) (deny default)` Seatbelt
     profile parameterized with `(param "MODEL_DIR")`, `(param "KERNEL_CACHE_DIR")`,
     and `(param "EXEC_PATH")` for `sandbox_init_with_parameters` and
     `sandbox-exec`.
- `--lock-syscalls` embeds the generated confinement header directly into the
  lowered C11 translation unit and calls `coax_sandbox_enter()` automatically in
  C `main()` before `coax_p_main()`.
- `coax/lib/sys/capabilities.coax` (`#module "coax.sys.capabilities"`,
  `#authority;`) provides `@linear` object-capability handles (`ReadOnlyFile`,
  `AppendOnlyFile`, `DirCap` with `RESOLVE_BENEATH` subpath validation,
  `BoundSocket`, `SandboxTicket`, and `CapAccounting` with `struct #invariant`
  conservation laws). In capability-confined units (loading
  `coax.sys.capabilities` or declaring `#sandbox_strict;`, outside `#boundary;`
  units), ambient `#foreign` filesystem/network declarations and ambient path or
  socket operations without a `@linear` capability handle are refused at compile
  time with `E0719`.

Focused tests live in `coax/tests/sandbox_confinement.py` and `coax/tests/trust.py`.

## Disjoint-slice `parallel_for` (`E0955`) & call-DAG lock levels (`E0956`–`E0957`)

`src/concurrency.cpp` and `lib/sync/{parallel,mutex}.coax` enforce two static concurrency guarantees on the checked call graph:

1. **Deterministic disjoint-slice `parallel_for` (`E0955`, `R15`):**
   - `parallel_for(lo..<hi, out, (idx: int, chunk: [] T) #effects(computes, reads, writes, traps) #stack_bound(BYTES) { ... });` partitions writable `out` into balanced disjoint sub-slices (`chunk_span`), lowered to a C11 `-pthread` worker pool honoring `pthread_attr_setstacksize` for `#stack_bound(BYTES)` and verified across `--workers 1,2,4,8` plus reverse schedule replay in `coax test`.
   - Capturing writable outer views (`[] T`), accessing `out` directly instead of `chunk`, mutating outer locals, moving outer `@linear` values, returning from the enclosing procedure, or reaching `io`, `clock`, `foreign`, `unsafe`, `suspends`, or `allocates` fails with `E0955`.
2. **Call-DAG lock-level deadlock freedom (`Mutex(T, $Level)` / `MutexGuard(T, $Level)`, `E0956`–`E0957`):**
   - `coax deps --effects` (`coax.effects.v1`) and `coax deps --trust` (`coax.trust.v1`) report `min_acquired_lock_level` (and `held_lock_intervals` in `coax.effects.v1`) for every concrete procedure.
   - Acquiring a blocking lock at `L_next <= L_held` (direct self-deadlock `L_next == L_held` or cross-procedure lock-order inversion) fails at compile time with `E0956` and its witness call chain.
   - Holding a `@linear` `MutexGuard` across `suspends`, blocking `io`, an unbounded `while` loop without `#decreases`, or a procedure `return` boundary fails with `E0957`.

Focused tests live in `coax/tests/concurrency.py`.
