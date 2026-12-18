# Introduction

Welcome to *The Coax Programming Language*. Before we write any code,
let's talk about what Coax is for, where it already runs, and how it
differs from the languages you probably know. Nothing in this chapter
needs the compiler, so if you'd rather start typing, skip to
[Chapter 1](ch01-getting-started.md) and come back later.

## What Coax is for

OpenAgents built its custom machine-learning inference and training framework,
**[Psionic](https://github.com/OpenAgentsInc/psionic)**, directly in Coax — with
zero Python and zero PyTorch. During a single token decode or training step on
Apple Silicon or an NVIDIA Confidential H100 GPU, host code dispatches quantized
matrix-multiply, attention, and state-space kernels compiled from checked Coax
directly into Metal 4 (`MPPTensorOpsMatMul2d` cooperative tensor ops) or CUDA
PTX/MMA, while CPU C11 code compiled from the *same* language manages KV-cache
pages, tokenizer tables, HTTP/Nostr transports, and BEP-52 model swarm pieces.

That's the kind of code Coax is for. It needs to be fast, which means you
control exact memory layout, nothing allocates behind your back, and the same
checked subset lowers to C11, Metal, CUDA, SPIR-V, WGSL, and WebAssembly. It
needs to be quick for humans and coding agents to iterate on, with sub-second
checks and zero header/preprocessor tax. And it needs to be right in ways that
C++ and Python make easy to get wrong: arithmetic that doesn't silently
overflow, slices that can't read past their end in debug or release, explicit
transitive `#effects(...)`, and `#authority` policy modules where every mutant
must be killed by a check.

This isn't hypothetical. Across [`OpenAgentsInc/psionic`](https://github.com/OpenAgentsInc/psionic)
and `coax/lib/` in this repository, Coax runs in production today:

- `coax/lib/compute/apple.coax` and `coax/lib/compute/mma.coax` provide typed
  Apple Metal 4 (`int8_t × int4b_format` / `uint4b_format` / `bf16` TensorOps)
  and NVIDIA CUDA (`cu_mma_bf16_16x8x16`, `cu_dp4a`, warp shuffles) compute
  primitives with CPU reference checks that Psionic's LLM, MoE, and voice
  kernels build on.
- `coax/lib/bittorrent/` implements BEP-52 v2 Merkle piece verification and
  swarm transport for model weight distribution.
- `coax/lib/crypto/`, `coax/lib/p2p/`, and `coax/lib/nostr/` implement constant-time
  hashes, AEADs, post-quantum KEMs (`ML-KEM`, `HQC`) and Sphinx mixnet cells,
  plus sovereign `#authority` custody, lifecycle, and quota policy gates
  (`coax/lib/nostr/sov/`).
- `coax/lib/compiler/` implements `coax0`'s own lexer, parser, type checker,
  borrow-origin kernel, and effect-contract solver in Coax itself.

*(Historical note: a few chapters and examples in this book still draw small
pedagogical snippets from OpenAgents' earlier 3D world/Verse prototypes, which
have since been retired, or from postponed Bitcoin wallet exercises; the
language rules they teach apply identically to Psionic and systems code.)*

Here's a small piece of Coax compute-schedule math — a procedure that works out
normalized progress `[0, 1]` across a warmup window:

```jai
// How far through the schedule `step` is, clamped to 0..1.
progress :: (w: Window, step: f64) -> f32 {
  if !(w.length > 0) { return 1; }
  return clamp01(f32((step - w.start) / f64(w.length)));
}
```

You can probably read most of it already. `progress` takes a `Window`
struct and a step position, and returns a 32-bit float. The conversions between
`f64` and `f32` are written out, because Coax never converts between
number types on its own. Native C, C++, or Swift hosts call exported Coax
procedures like this directly through a C header that `coax0` generates.

Policy modules show the verification side of the language:

```jai
#import "Basic";
#authority;

// Hard per-session compute credit ceiling in micro-USD ($10,000.00).
MAX_BUDGET_MICROS :: 10_000_000_000;

// Convert whole cents to micro-USD; refuse negative or out-of-range inputs.
budget_cents_to_micros :: (cents: int) -> int #export_c #effects(computes) {
  if cents < 0 || cents > MAX_BUDGET_MICROS / 10_000 { return -1; }
  return cents * 10_000;
}
```

The `#authority` line tells the compiler that this file makes decisions
that matter, so every procedure in it must be exercised by a check, checks
run on every build, and `coax mutate` verifies that changing any operator,
boundary, or constant causes a check to fail. We'll write checks of our own in
Chapter 2 and cover them fully in [Chapter 11](ch11-writing-checks.md) and
[Chapter 22](ch22-agents.md).

Beyond GPU compute and policy kernels, OpenAgents' cloud, desktop, and CLI
runtimes share wire schemas, and Coax generates bounded borrowed protobuf
codecs directly from descriptors ([Chapter 18](ch18-protocol.md)).

## How Coax compares

If you know C, C++, Jai or Rust, it helps to see where Coax sits.

**C.** Coax compiles to C today. Every Coax program becomes one C11
file, which any C compiler can build, including Xcode's clang for the
iPhone app. So Coax has C's cost model: structs are plain
data, calls are calls, nothing is garbage collected. What Coax adds is
everything C leaves to you: integer overflow and out-of-bounds indexing
stop the program with the file and line instead of being undefined
behavior, strings carry their length, there are no header files or
preprocessor, and the compiler can run your code while compiling.

**C++.** Coax deliberately leaves out most of what makes C++ big:
classes, inheritance, constructors and destructors, exceptions,
templates as a separate language. Cleanup is written with `defer` at
the place you acquire something, so you can see it. Generic procedures
and fixed-storage structs support four built-in constraints, with errors
that name an incompatible binding. General user-defined constraints remain
planned.

**Jai.** Coax is a descendant of Jai, and if you know Jai most of the
syntax will look familiar: `name :: value`, `:=`, `#run`, `print` with
`%`, `defer`, `---` for uninitialized storage. The differences come from
our situation. Errors have stable codes and fix text that agents can act
on. Planned job syntax lists exactly what each job reads and writes.
Determinism and protocol metadata are part of the language design.
[Appendix C](appendix-c-jai.md) has the details.

**Rust.** Rust makes memory safety its central promise and enforces it
with a borrow checker. Coax doesn't make that promise. Pointers, when
they arrive, will be managed by hand as in C, and there is no general
borrow checker. Instead Coax checks the specific things that go wrong in
engine code: arithmetic, bounds, casts, and (planned) which jobs touch
which data at the same time, which [Chapter 14](ch14-jobs.md) covers.
Coax also aims to build much faster, and it treats compile-time
execution as an everyday tool.

> Note: Several comparisons above describe plans. Generics, pointers and
> jobs aren't in `coax0` yet. Each chapter says what runs today.

## What Coax is trying to achieve

The specification (`coax/spec.md`) states what Coax has to deliver, each
with a concrete way to test it. Here they are in plain terms:

1. A short loop from editing code to seeing the result, measured end to
   end, including checking, linking, launching and reloading.
2. Control of representation: you can see field offsets, padding,
   ownership and memory layout, down to the generated C.
3. Compile-time programming: bounded, typed computation today, and code
   that generates checked code later.
4. Native Apple integration that keeps the Swift host, the C interface
   and the Metal path as they are.
5. Browser delivery, proved separately on WebAssembly.
6. Deterministic simulation: the same replay gives the same output on
   every architecture and with any number of worker threads.
7. Explicit lifetimes: world, level, scratch and pool memory each have
   a visible owner and a visible reset point.
8. Safe parallel scheduling, claimed only after the real aliasing rules
   are checked.
9. Stable interchange with the OpenAgents Protocol's public schemas.
10. Inspectable tools: errors point at your source, and generated code
    can always be read.
11. Incremental adoption: Coax code lives beside the existing C and C++
    without replacing their builds.

None of these is a speed number. A small compiler that makes one real
workflow better is worth more to us than a large language that exists
only on paper, which is why `coax0` is small and why the book is careful
to say what it can do.

## Where the language is going

This table maps what Coax adds to the chapters that cover it:

| Area | What Coax does | Chapter |
| --- | --- | --- |
| Runtime checks | Overflow, division, bounds, cast and shift checks today; handle checks planned | [1](ch01-getting-started.md), [3](ch03-common-concepts.md) |
| Diagnostics | Stable codes, the source line, and a fix | [4](ch04-reading-errors.md) |
| Equality and hashing | Built-in `equatable` bounds today; `#derive(eq, hash)` and user-defined constraints planned | [5](ch05-structs-enums-unions.md), [8](ch08-generics.md) |
| Compile time | Bounded `#run` and `#assert` today; typed code generation later | [9](ch09-compile-time.md) |
| Checks | `#test`, `#forall`, `#authority` and `coax mutate` today | [11](ch11-writing-checks.md) |
| Parallelism | A job's capture list is its effects (planned) | [14](ch14-jobs.md) |
| Determinism | Plain IEEE floats today; `strict` mode, `fixed32` and ordered tables planned | [16](ch16-determinism.md) |
| GPU | Scalar Metal, bounded compute and WGSL graphics modules implemented; general GPU layouts and shader declaration syntax remain planned | [17](ch17-gpu.md) |
| Protocol | Field numbers, limits and versions on the type | [18](ch18-protocol.md) |
| Hot reload | Persistent state behind a versioned C boundary (planned) | [19](ch19-builds-hot-reload.md) |
| Tooling | Errors as JSON today; the compiler as a server agents can query, planned | [22](ch22-agents.md) |

And some things Coax will not have: no garbage collector, no exceptions,
no constructors and destructors, no inheritance, no header files and no
preprocessor. It also won't load new code at run time on iOS, because
Apple doesn't allow it. Hot reload is for development machines
([Chapter 19](ch19-builds-hot-reload.md)).

With that, let's build the compiler and write some code.
