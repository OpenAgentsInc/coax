#!/usr/bin/env bash
# Firm reason: 2 (native C11 ASan/UBSan + release latency benchmark and wasm32 WASI reactor qualification harness)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
coax="${COAX:-$repo/coax/bin/coax}"
cc="${COAX_CC:-cc}"
work="$(mktemp -d "${TMPDIR:-/tmp}/coax-pq-btc.XXXXXX")"
trap 'rm -rf "$work"' EXIT

# 1. Emit release C11 library from pq_bitcoin_e2e.coax + slh_dsa.coax exports
"$coax" c "$repo/coax/tests/bitcoin/pq_bitcoin_e2e.coax" --library --release --header "$work/pq_bitcoin_e2e.h" > "$work/pq_bitcoin_e2e.c"

# 2. Native C11 ASan/UBSan qualification
leaks=1; [[ $(uname -s) == Darwin ]] && leaks=0
ASAN_OPTIONS="detect_leaks=$leaks:abort_on_error=1" UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" \
  "$cc" -std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
  -I"$work" "$work/pq_bitcoin_e2e.c" "$here/pq_bitcoin_bench.c" -lm -o "$work/pq_btc_asan"
ASAN_OPTIONS="detect_leaks=$leaks:abort_on_error=1" UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" \
  "$work/pq_btc_asan"

# 3. Native C11 -O3 empirical benchmark
"$cc" -std=c11 -O3 -I"$work" "$work/pq_bitcoin_e2e.c" "$here/pq_bitcoin_bench.c" -lm -o "$work/pq_btc_bench"
"$work/pq_btc_bench"

# 4. Wasm32-wasip1 reactor qualification
wasm_clang="/opt/homebrew/opt/llvm/bin/clang"
wasi_sys="/opt/homebrew/opt/wasi-libc/share/wasi-sysroot"
wasi_rt="/opt/homebrew/opt/wasi-runtimes/share/wasi-runtimes"
if [[ -x "$wasm_clang" && -d "$wasi_sys" ]] && command -v bun >/dev/null 2>&1; then
  export PATH="/opt/homebrew/opt/lld/bin:$PATH"
  cp "$work/pq_bitcoin_e2e.c" "$work/pq_bitcoin_wasm_gen.c"
  cp "$here/pq_bitcoin_wasm.c" "$work/pq_bitcoin_wasm.c"
  "$wasm_clang" --target=wasm32-wasip1 --sysroot="$wasi_sys" -resource-dir="$wasi_rt" \
    -std=c11 -O2 -mexec-model=reactor -Wl,--export-memory -Wl,-z,stack-size=2097152 \
    -I"$work" "$work/pq_bitcoin_wasm.c" -lm -o "$work/pq_bitcoin.wasm"
  WASM_PATH="$work/pq_bitcoin.wasm" bun -e '
    const fs = require("fs");
    const bytes = fs.readFileSync(process.env.WASM_PATH);
    const mod = new WebAssembly.Module(bytes);
    const wasi = new Proxy({
      proc_exit: (c) => { throw new Error("proc_exit " + c); }
    }, { get: (t, k) => t[k] || (() => 0) });
    const inst = new WebAssembly.Instance(mod, { wasi_snapshot_preview1: wasi });
    if (inst.exports._initialize) inst.exports._initialize();
    const rc = inst.exports.pq_bitcoin_wasm_selftest();
    if (rc !== 0) { console.error("FAIL wasm32 pq_bitcoin rc=" + rc); process.exit(1); }
    console.log("PASS wasm32 Post-Quantum Bitcoin E2E selftest (rc=0)");
  '
fi
