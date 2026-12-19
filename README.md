# Coax

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)

The **Coax** programming language, self-hosted compiler (`coax0`), standard library, GPU compute intrinsics, generic Web/WebGPU runtime, and the Coax Book.

Coax is a statically typed ML, GPU compute, and verified-systems language built for agent-authored performance code. OpenAgents wrote its custom ML inference and training framework, **[Psionic](https://github.com/OpenAgentsInc/psionic)**, directly in Coax (zero Python, zero PyTorch — compiling quantized tensor kernels to Apple Silicon Metal 4 `MPPTensorOpsMatMul2d`, NVIDIA CUDA PTX/MMA, CPU C11, SPIR-V, and WebGPU WGSL from one checked language), alongside `#authority` mutation-tested protocol, P2P, BEP-52 model-swarm, Nostr, and post-quantum cryptography libraries. Built-in compile-time checks (`#test`, `#forall`), `#authority` zero-survivor mutation gates, transitive `#effects(...)`, recoverable `#transaction` blocks, and deterministic math/spatial types ship in the compiler itself with zero external proof or solver dependencies.

## Quick Start

```sh
# Install the published checked compiler (or bootstrap from C11/C++20 seeds)
./build.sh

# Check the compiler version and capabilities
./coax/bin/coax version
./coax/bin/coax status

# Run targeted compiler tests
./coax/tests/run.sh --only packages sources serve provenance release

# Run the Coax Book examples & structure checks
bash books/coax/check-examples.sh
python3 books/coax/check-structure.py
```

## Repository Layout

- `coax/` — Compiler (`src/`, `bootstrap/`, `lib/compiler/`), standard libraries (`lib/`), platform shims (`platform/`), generic Web/WebGPU host & tool runner (`web/`), remote runner & hooks (`remote/`), tests (`tests/`), and language specification (`spec.md`, `STATUS.md`, `CHANGELOG.md`, `RELEASE.md`).
- `books/coax/` — *The Coax Programming Language* book, examples, and verification harnesses.
- `scripts/coax-release.sh` — Release metadata/catalogue validator and generator.
- `build.sh` — Convenience entry point to `coax/build.sh`.

## Consuming Coax from Another Repository

Add `OpenAgentsInc/coax` as a git submodule at `vendor/coax` and declare package roots in your repo's `coax.toml`:

```toml
[packages]
coax = "vendor/coax/coax/lib"
```

Then import standard libraries with `#load "@coax/json/json.coax";` or build the compiler with `./vendor/coax/build.sh` (which fetches the matching checked binary from `OpenAgentsInc/coax` GitHub Releases in seconds).

## Provenance

Extracted cleanly from `OpenAgentsInc/openagents@9e2bb6d3aa` on 2026-12-02.

## License

MIT + NO CLAUDE License (`MITNC-1.0`, `LicenseRef-MITNC-1.0`) — see [LICENSE](LICENSE).
