# Foreword

Coax started from a frustration that anyone who has worked on ML runtimes,
GPU kernels, or real-time engines will recognize. The code on the hot path
has to be fast, so it ends up split between Python glue and sprawling C++,
CUDA, and Metal codebases. C++ is slow to build, hard for agents or humans
to change safely, and keeps critical facts out of sight: how big a struct
really is, whether a slice access can go out of bounds, which effects a
procedure can reach, and whether two builds of a computation will give the
same bits. Rather than build our ML and systems stack on Python and C++,
we built Coax — and wrote our entire custom ML framework,
**[Psionic](https://github.com/OpenAgentsInc/psionic)**, in it.

Coax draws heavily on Jonathan Blow's Jai, which showed that a systems
language can compile quickly, run ordinary code at compile time, and still
feel small. We shaped it for our situation. Most of our code is written by
coding agents, so the compiler's errors carry stable codes and concrete fixes,
shadowing and implicit conversions are refused, and `#authority` modules must
kill every syntactic mutant before landing. Our ML kernels and simulations need
explicit numerical rules across CPU C11, Apple Silicon Metal 4 Neural
Accelerators, NVIDIA CUDA Tensor Cores, SPIR-V, and WebGPU WGSL. Our wire data
crosses public protocols, so types carry explicit layouts and bounds. And native
C, C++, and Swift hosts link Coax libraries cleanly through generated C11 headers
with static layout assertions.

The compiler today, `coax0`, turns a checked subset of the language into
readable C11 and native GPU compute/graphics shaders (`coax metal-compute`,
`coax cuda`, `coax spirv`, `coax wgsl`), with a self-hosted lexer, parser, and
type checker written in Coax itself. In production it already powers Psionic's
quantized LLM and voice serving/training kernels, BEP-52 model swarm distribution,
and `#authority`-verified Nostr, P2P, and post-quantum cryptography libraries
*(earlier 3D world/Verse prototypes referenced in a few historical chapters have
been retired, and Bitcoin Core / wallet tracks are postponed)*. Where later
roadmap chapters describe features that are still planned, this book marks the
difference explicitly: when it shows compiler output, that output came from
`coax0`.

We hope you'll read it with a terminal open.

*OpenAgents, October 2026 (updated December 2026)*
