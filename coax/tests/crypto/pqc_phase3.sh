#!/usr/bin/env bash
# Firm reason: 2 (independent OpenSSL 4.x C11 ASan/UBSan and wasm32 WASI differential/ABI oracles; no product implementation)
# Native C11 (ASan/UBSan + OpenSSL 4.x differential checks) and wasm32
# verification for FIPS 204 ML-DSA-44/65/87 (OpenAgentsInc/coax#2).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
coax="${COAX:-$repo/coax/bin/coax}"
cc="${COAX_CC:-cc}"
work="$(mktemp -d "${TMPDIR:-/tmp}/coax-pqc3.XXXXXX")"
trap 'rm -rf "$work"' EXIT

"$coax" test "$repo/coax/lib/crypto/ml_dsa.coax" --library
"$coax" c "$repo/coax/lib/crypto/ml_dsa.coax" --library --header "$work/ml_dsa.h" > "$work/ml_dsa.c"

pq_openssl=""
for cand in "${OPENSSL_BIN:-}" openssl /opt/homebrew/opt/openssl/bin/openssl /opt/homebrew/opt/openssl@4/bin/openssl /opt/homebrew/opt/openssl@3/bin/openssl; do
  if [[ -n "$cand" ]] && command -v "$cand" >/dev/null 2>&1 && "$cand" list -signature-algorithms 2>/dev/null | grep -qi 'ML-DSA-65'; then
    pq_openssl="$(command -v "$cand")"; break
  fi
done

if [[ -n "$pq_openssl" ]]; then
  ossl_prefix="$(cd "$(dirname "$pq_openssl")/.." && pwd)"
  leaks=1; [[ $(uname -s) == Darwin ]] && leaks=0
  export ASAN_OPTIONS="detect_leaks=$leaks:abort_on_error=1" UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"
  "$cc" -std=c11 -O2 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
    -I"$work" -I"$ossl_prefix/include" \
    "$work/ml_dsa.c" "$here/pqc_phase3_diff.c" \
    -L"$ossl_prefix/lib" -Wl,-rpath,"$ossl_prefix/lib" -lcrypto -lm -o "$work/pqc_phase3_diff"
  "$work/pqc_phase3_diff"
fi

wasm_clang="/opt/homebrew/opt/llvm/bin/clang"
wasi_sys="/opt/homebrew/opt/wasi-libc/share/wasi-sysroot"
wasi_rt="/opt/homebrew/opt/wasi-runtimes/share/wasi-runtimes"
if [[ -x "$wasm_clang" && -d "$wasi_sys" ]] && command -v bun >/dev/null 2>&1; then
  export PATH="/opt/homebrew/opt/lld/bin:$PATH"
  "$coax" c "$repo/coax/lib/crypto/ml_dsa.coax" --library --release > "$work/mldsa_wasm_gen.c"
  cp "$here/pqc_phase3_wasm.c" "$work/pqc_phase3_wasm.c"
  "$wasm_clang" --target=wasm32-wasip1 --sysroot="$wasi_sys" -resource-dir="$wasi_rt" \
    -std=c11 -O2 -mexec-model=reactor -Wl,--export-memory -Wl,-z,stack-size=1048576 \
    -I"$work" "$work/pqc_phase3_wasm.c" -lm -o "$work/pqc_phase3.wasm"
  WASM_PATH="$work/pqc_phase3.wasm" bun -e '
    const fs = require("fs");
    const bytes = fs.readFileSync(process.env.WASM_PATH);
    const mod = new WebAssembly.Module(bytes);
    const wasi = new Proxy({
      proc_exit: (c) => { throw new Error("proc_exit " + c); }
    }, { get: (t, k) => t[k] || (() => 0) });
    const inst = new WebAssembly.Instance(mod, { wasi_snapshot_preview1: wasi });
    if (inst.exports._initialize) inst.exports._initialize();
    const rc = inst.exports.mldsa_wasm_selftest();
    if (rc !== 0) { console.error("FAIL wasm32 rc=" + rc); process.exit(1); }
    console.log("PASS wasm32 FIPS 204 ML-DSA-65 selftest (rc=0)");
  '
fi
