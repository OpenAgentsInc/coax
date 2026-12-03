# Coax

The **Coax** programming language, self-hosted compiler (`coax0`), standard library, generic Web/WebGPU runtime, and the Coax Book.

Coax is a statically typed systems, GPU, and verified-protocol language with built-in compile-time checks (`#test`, `#forall`), `#authority` mutation-tested policy modules, explicit `#effects(...)`, deterministic math/spatial types, and native C11 / Metal / CUDA / WGSL / WebAssembly code generation.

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

Apache License 2.0 — see [LICENSE](LICENSE).
