#!/usr/bin/env bash
# Build coax0 to coax/bin/coax: C++20 evaluator/emitter plus Coax lexer, parser, checker, source loader and importer
# compiled to C11. Host C/C++ compilers and shell tools only.
# Internal second-stage bootstrap, run on an isolated source snapshot.
set -euo pipefail
replay_input=""
if [[ $# == 3 && "$1" == --private-replay-checker-cache ]]; then
  replay_input="$2"
  export COAX_CHECKER_MUTATION_SHARDS="$3"
elif [[ $# != 1 || "$1" != --private-snapshot ]]; then
  echo 'internal private-snapshot bootstrap: use coax/build.sh' >&2; exit 2
fi
export LC_ALL=C
cd "$(dirname "$0")"
cd "$(pwd -P)"
root="$(cd .. && pwd -P)"
input_identity="$(./provenance.sh fingerprint "$root")"
mkdir -p bin
# The C++ driver at -O2: its evaluator runs every #authority check, and -O2 inlines
# the Value moves and destructors each node costs (#12657). The C seeds stay -O1;
# the final compiler's own Coax is compiled at -O3 (below).
host_flags=(-std=c++20 -O2 -g -ffp-contract=off -Wall -Wextra -Wno-missing-field-initializers)
if [[ -n "${COAX_HOST_TARGET:-}" ]]; then host_flags+=(-target "$COAX_HOST_TARGET"); fi
c_flags=(-std=c11 -O1 -g)
# Extra link flags for the executables (stage0, coax, provenance-check):
# published Linux builds link statically (COAX_LDFLAGS=-static), so one
# build runs on any Linux of its architecture (coax/RELEASE.md, Published builds).
read -r -a link_flags <<< "${COAX_LDFLAGS:-}"
if [[ -n "${COAX_HOST_TARGET:-}" ]]; then c_flags+=(-target "$COAX_HOST_TARGET"); fi
# Stage0 has the language frontend but deliberately no proto implementation.
# It compiles the authoritative Coax importer, then we link that C11 object
# into the standalone final compiler. Nothing is downloaded or interpreted.
./check-proto-cap.sh lib/proto/wire.coax lib/proto/importer.coax
if [[ -n "$replay_input" ]]; then
  replay_input="$(cd "$replay_input" && pwd -P)"
  for artifact in stage0 proto_runtime.inc stage0.record; do
    [[ -f "$replay_input/$artifact" && ! -L "$replay_input/$artifact" ]] || { echo "coax bootstrap: missing retained $artifact" >&2;exit 1; }
  done
  work="$(mktemp -d bin/.replay-XXXXXXXX)"
  trap 'rm -rf "$work"' EXIT
  cp "$replay_input/stage0" "$work/stage0"
  cp "$replay_input/proto_runtime.inc" "$work/proto_runtime.inc"
else
work="bin/.bootstrap-$$"
mkdir -p "$work"
trap 'rm -rf "$work"' EXIT
{
  printf 'static constexpr char PROTO_CORE_SOURCE[] = R"COAX_CORE('
  cat lib/proto/wire.coax
  printf ')COAX_CORE";\nstatic constexpr char PROTO_MEMORY_SOURCE[] = R"COAX_MEMORY('
  cat lib/proto/memory.coax
  printf ')COAX_MEMORY";\nstatic constexpr char PROTO_IMPORTER_SOURCE[] = R"COAX_IMPORTER('
  cat lib/proto/importer.coax
  printf ')COAX_IMPORTER";\nstatic constexpr char PROTO_FINGERPRINT_SOURCE[] = R"COAX_FP('
  cat lib/crypto/sha256-kernel.coax lib/proto/fingerprint.coax
  printf ')COAX_FP";\n'
} > "$work/proto_runtime.inc"
pids=()
for seed in budget check-domains profiles mutation-schedule lexer parser checker sources errors-pass verify-pass jobs-pass trap-elide cli-args-pass diagnostics-pass emit-c-pass eval-pass manifest-pass; do
  "${CC:-cc}" "${c_flags[@]}" -c "bootstrap/$seed.c" -o "$work/seed-$seed.o" &
  pids+=("$!")
done
"${CC:-cc}" "${c_flags[@]}" -O2 -c src/host_shim.c -o "$work/host_shim.o" &
pids+=("$!")
for pid in "${pids[@]}"; do wait "$pid"; done
"${CXX:-c++}" "${host_flags[@]}" -DCOAX_BOOTSTRAP_IMPORTER -I bootstrap -I "$work" -o "$work/stage0" src/main.cpp "$work/host_shim.o" "$work/seed-check-domains.o" "$work/seed-mutation-schedule.o" "$work/seed-budget.o" "$work/seed-profiles.o" "$work/seed-lexer.o" "$work/seed-parser.o" "$work/seed-checker.o" "$work/seed-sources.o" "$work/seed-errors-pass.o" "$work/seed-verify-pass.o" "$work/seed-jobs-pass.o" "$work/seed-trap-elide.o" "$work/seed-cli-args-pass.o" "$work/seed-diagnostics-pass.o" "$work/seed-emit-c-pass.o" "$work/seed-eval-pass.o" "$work/seed-manifest-pass.o" ${link_flags[@]+"${link_flags[@]}"}
fi
# Gate results. A passing stage0 gate is kept in $COAX_GATE_CACHE (default
# ~/.cache/coax-gates/) under a key that hashes stage0's inputs, the gate's
# command and the bytes of every source the gate reads (`stage0 deps`). A gate
# with the same key passed before on this machine is reused, and the log names
# it; any other gate runs. Only passes are kept. COAX_BUILD_FRESH=1 runs every
# gate. Every gate's time is printed, so the log shows where the build goes.
sha() { if command -v shasum > /dev/null 2>&1; then shasum -a 256 | awk '{print $1}'; else sha256sum | awk '{print $1}'; fi; }
gate_cache="${COAX_GATE_CACHE:-$HOME/.cache/coax-gates}"
[[ -z "${COAX_BUILD_FRESH:-}" ]] || gate_cache=""
stage0_identity() {
  local path
  {
    printf 'coax-stage0-v1\0'
    while IFS= read -r -d '' path; do printf '%s\0%s\0' "$path" "$(sha < "$path")"; done < <(find src bootstrap -type f -print0 | sort -z)
    printf 'proto_runtime\0%s\0' "$(sha < "$work/proto_runtime.inc")"
    printf 'flags\0%s\0%s\0' "${host_flags[*]}" "${c_flags[*]}"
    printf 'cc\0%s\0%s\0' "$(command -v "${CC:-cc}")" "$("${CC:-cc}" --version)"
    printf 'cxx\0%s\0%s\0' "$(command -v "${CXX:-c++}")" "$("${CXX:-c++}" --version)"
    printf 'host\0%s\0%s\0' "$(uname -s)" "$(uname -m)"
    if [[ "$(uname -s)" == Darwin ]]; then printf 'sdk\0%s\0%s\0' "$(xcrun --show-sdk-path)" "$(xcrun --show-sdk-version)"; fi
    for path in COAX_CC COAX_LDFLAGS COAX_HOST_TARGET SDKROOT MACOSX_DEPLOYMENT_TARGET IPHONEOS_DEPLOYMENT_TARGET DEVELOPER_DIR CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH LIBRARY_PATH; do
      printf '%s\0%s\0' "$path" "${!path-}"
    done
  } | sha
}
# The key of a stage0 gate in $key, left empty when its sources can't be
# listed. Gates run in the main shell, so one file's closure is hashed once.
closure_file="" closure=""
gate_key() {
  local deps path list
  key=""
  if [[ "$closure_file" != "$3" ]]; then
    closure_file="$3" closure=""
    deps="$("$work/stage0" deps "$3" 2> /dev/null)" || return 0
    list="$(printf '%s' "$deps" | tr -d '\n' | sed -n 's/.*"sources":\[\(.*\)\],"descriptors":\[\(.*\)\]}$/\1,\2/p' | tr ',' '\n' | sed -e 's/^"//' -e 's/"$//')"
    [[ -n "$list" ]] || return 0
    while IFS= read -r path; do
      [[ -z "$path" || ( -f "$path" && ! -L "$path" ) ]] || return 0
    done <<< "$list"
    closure="$({
      printf '%s\0' "${deps//"$root"\//}"
      while IFS= read -r path; do
        [[ -n "$path" ]] && printf '%s\0%s\0' "${path#"$root"/}" "$(sha < "$path")"
      done <<< "$list"
    } | sha)"
  fi
  [[ -n "$closure" ]] || return 0
  key="$({ printf 'coax-gate-v1\0%s\0%s\0' "$stage0_id" "$closure"; printf '%s\0' "${@:2}"; } | sha)"
}
# A mutation gate that fails only on survivors is judged by mutation-gate.sh
# against COAX_MUTATION_CHANGED (the lines changed since a base, from
# coax/build.sh; unset or "strict": every survivor gates). A survivor gates on
# a changed line, or when the change removed a check from its file or from the
# gate's mutated file. Other survivors are listed in bin/mutation-survivors and
# do not stop the build. Their
# gate result is kept with its survivors, and judged again on reuse.
mutation_changed="${COAX_MUTATION_CHANGED:-strict}"
: > "$work/mutation-survivors"
judge() {   # judge LABEL SURVIVORS: 0 when none of them gates
  local gating
  # Labelled, so a check removed from the mutated file gates its survivors.
  sed "s|^|$1: |" "$2" > "$work/survivors.labelled"
  if gating="$(./mutation-gate.sh verdict "$mutation_changed" "$work/survivors.labelled")"; then
    echo "coax bootstrap: $(wc -l < "$2" | tr -d ' ') survivor(s) the change did not cause, reported, not gating: $1"
    sed "s|^|$1: |" "$2" >> "$work/mutation-survivors"
    return 0
  fi
  if [[ "$mutation_changed" == strict ]]; then echo "coax bootstrap: surviving mutants stop the build, the full mutation check ($1):" >&2
  else echo "coax bootstrap: surviving mutants on changed lines stop the build ($1):" >&2; fi
  printf '%s\n' "$gating" | sed 's/^/  /' >&2
  return 1
}
invoke_gate() {
  # A manifest is only an input to the real supported merge. The original
  # full mutation command remains the gate/cache identity, and gate() alone
  # records a successful verdict. No partial record or caller pass bit waives it.
  if [[ $# == 3 && "$1" == "$work/stage0" && "$2" == mutate && "$3" == lib/compiler/checker.coax && -n "${COAX_CHECKER_MUTATION_SHARDS:-}" ]]; then
    gate_key "$@"
    [[ -n "$closure" ]] || { echo 'coax bootstrap: cannot bind checker shard source closure' >&2;return 1; }
    ./bootstrap-mutation-shards.sh "$COAX_CHECKER_MUTATION_SHARDS" "$1" "$closure" "$3"
  elif [[ "$1" == "$work/stage0" && "$2" == mutate && -n "$gate_cache" ]] && mkdir -p "$gate_cache/killers" 2> /dev/null; then
    # Killing checks (#12646): each mutant first runs the check that killed it
    # in this gate's last complete run, kept per gate command, whatever stage0
    # or the sources were then. Only a failure on this graph counts as a kill,
    # so the verdict is the one a run without the file gives; the file only
    # saves the checks before the killer. It is not part of the gate's key.
    "$@" --killers "$gate_cache/killers/$(printf '%s\0' "${@:3}" | sha)"
  else
    "$@"
  fi
}
gate() {
  local start=$SECONDS label="${*//"$work"\//}" key=""
  # COAX_MUTATION=0 (release.sh): no mutation gate runs. Mutation is a
  # report, never a wait: the publisher and the full check run it.
  if [[ "$2" == mutate && "${COAX_MUTATION:-1}" == 0 ]]; then echo "coax bootstrap: skipped  $label (COAX_MUTATION=0)"; return 0; fi
  if [[ -n "$gate_cache" && "$1" == "$work/stage0" && ( "$2" == test || "$2" == mutate ) ]]; then
    gate_key "$@"
    if [[ -n "$key" && -f "$gate_cache/$key" ]]; then
      sed -n 's/^survivor //p' "$gate_cache/$key" > "$work/survivors"
      if [[ ! -s "$work/survivors" ]]; then echo "coax bootstrap: reused   $label"; return 0; fi
      echo "coax bootstrap: reused   $label (with survivors)"
      judge "$label" "$work/survivors"; return
    fi
  fi
  if invoke_gate "$@" > "$work/gate.log" 2>&1; then
    echo "coax bootstrap: $(printf '%5d' $((SECONDS - start))) s  $label"
    if [[ -n "$key" ]] && mkdir -p "$gate_cache" 2> /dev/null; then
      printf '%s\n' "$label" > "$gate_cache/.$key.$$" && mv "$gate_cache/.$key.$$" "$gate_cache/$key"
    fi
    return 0
  fi
  if [[ "$2" == mutate ]] && ./mutation-gate.sh survivors < "$work/gate.log" > "$work/survivors"; then
    echo "coax bootstrap: $(printf '%5d' $((SECONDS - start))) s  $label"
    if [[ -n "$key" ]] && mkdir -p "$gate_cache" 2> /dev/null; then
      { printf '%s\n' "$label"; sed 's/^/survivor /' "$work/survivors"; } > "$gate_cache/.$key.$$" && mv "$gate_cache/.$key.$$" "$gate_cache/$key"
    fi
    judge "$label" "$work/survivors" && return 0
  fi
  cat "$work/gate.log" >&2
  return 1
}
stage0_id="$(stage0_identity)"
if [[ -n "$replay_input" ]]; then
  {
    IFS= read -r saved_schema; IFS= read -r saved_stage0; IFS= read -r saved_binary; IFS= read -r saved_input
    if IFS= read -r extra || [[ -n "${extra:-}" ]]; then echo 'coax bootstrap: malformed retained stage0 record' >&2;exit 1;fi
  } < "$replay_input/stage0.record"
  [[ "$saved_schema" == coax-stage0-artifact-v1 && "$saved_stage0" == "$stage0_id" && "$saved_binary" == "$(sha < "$work/stage0")" && "$saved_input" == "$input_identity" ]] || { echo 'coax bootstrap: retained stage0 binary or input identity differs' >&2;exit 1; }
  gate "$work/stage0" mutate lib/compiler/checker.coax
  exit 0
fi
# Construction identity is not a pass: replay still requires the real complete
# merge. Retaining it lets a bounded command finish that gate later through the
# same gate/cache machinery without rebuilding a different debug-path binary.
printf 'coax-stage0-artifact-v1\n%s\n%s\n%s\n' "$stage0_id" "$(sha < "$work/stage0")" "$input_identity" > "$work/stage0.record"
# Validate release metadata before expensive compiler gates. Stage0 uses the
# checked-in header seed; final publication must match the canonical Coax data.
gate "$work/stage0" test release-model.coax
gate "$work/stage0" mutate release-model.coax
gate "$work/stage0" test changelog-model.coax
gate "$work/stage0" mutate changelog-model.coax --root-only
COAX_RELEASE_COMPILER="$PWD/$work/stage0" ../scripts/coax-release.sh --check
gate "$work/stage0" test lib/compiler/budget.coax
gate "$work/stage0" test lib/compiler/strict-math.coax --library
"$work/stage0" c lib/compiler/strict-math.coax --library --header "$work/strict-math.h" > "$work/strict-math.c"
cmp bootstrap/strict-math.c "$work/strict-math.c"
cmp bootstrap/strict-math.h "$work/strict-math.h"
{ printf 'R"COAXSM('; cat "$work/strict-math.c"; printf ')COAXSM"\n'; } > "$work/strict-math.inc"
cmp bootstrap/strict-math.inc "$work/strict-math.inc"
gate "$work/stage0" test lib/compiler/transaction-runtime.coax --library
gate "$work/stage0" mutate lib/compiler/transaction-runtime.coax --library --root-only
"$work/stage0" c lib/compiler/transaction-runtime.coax --library --header "$work/transaction-runtime.h" > "$work/transaction-runtime.c"
cmp bootstrap/transaction-runtime.c "$work/transaction-runtime.c"
cmp bootstrap/transaction-runtime.h "$work/transaction-runtime.h"
{ printf 'R"COAXTX('; cat "$work/transaction-runtime.c"; printf ')COAXTX"\n'; } > "$work/transaction-runtime.inc"
cmp bootstrap/transaction-runtime.inc "$work/transaction-runtime.inc"
gate "$work/stage0" mutate lib/compiler/budget.coax
"$work/stage0" c lib/compiler/budget.coax --library --header "$work/budget.h" > "$work/budget.c"
cmp bootstrap/budget.c "$work/budget.c"
cmp bootstrap/budget.h "$work/budget.h"
gate "$work/stage0" test lib/compiler/check-domains.coax
gate "$work/stage0" mutate lib/compiler/check-domains.coax --root-only
"$work/stage0" c lib/compiler/check-domains.coax --library --header "$work/check-domains.h" > "$work/check-domains.c"
cmp bootstrap/check-domains.c "$work/check-domains.c"
cmp bootstrap/check-domains.h "$work/check-domains.h"
gate "$work/stage0" test lib/compiler/profiles.coax
gate "$work/stage0" mutate lib/compiler/profiles.coax
"$work/stage0" c lib/compiler/profiles.coax --library --header "$work/profiles.h" > "$work/profiles.c"
cmp bootstrap/profiles.c "$work/profiles.c"
cmp bootstrap/profiles.h "$work/profiles.h"
gate "$work/stage0" test lib/compiler/provenance.coax
gate "$work/stage0" mutate lib/compiler/provenance.coax
"$work/stage0" c lib/compiler/provenance.coax --library --header "$work/provenance.h" > "$work/provenance.c"
gate "$work/stage0" test lib/compiler/mutation-schedule.coax
gate "$work/stage0" mutate lib/compiler/mutation-schedule.coax
"$work/stage0" c lib/compiler/mutation-schedule.coax --library --header "$work/mutation-schedule.h" > "$work/mutation-schedule.c"
cmp bootstrap/mutation-schedule.c "$work/mutation-schedule.c"
cmp bootstrap/mutation-schedule.h "$work/mutation-schedule.h"
gate "$work/stage0" test lib/compiler/compute.coax
gate "$work/stage0" mutate lib/compiler/compute.coax
gate "$work/stage0" test lib/compiler/effects.coax
gate "$work/stage0" mutate lib/compiler/effects.coax --root-only
gate "$work/stage0" test lib/compiler/syscalls.coax
gate "$work/stage0" mutate lib/compiler/syscalls.coax --root-only
gate "$work/stage0" test lib/compiler/script-profile.coax
gate "$work/stage0" mutate lib/compiler/script-profile.coax --root-only
gate "$work/stage0" test lib/compiler/quantity.coax
gate "$work/stage0" mutate lib/compiler/quantity.coax --root-only
gate "$work/stage0" test lib/compiler/native-checks.coax
gate "$work/stage0" mutate lib/compiler/native-checks.coax
gate "$work/stage0" test lib/compiler/native-execution.coax
# Dependency policies have their own mutation gates above; retain their full baseline here.
gate "$work/stage0" mutate lib/compiler/native-execution.coax --root-only
gate "$work/stage0" test lib/compiler/quantified-execution.coax
gate "$work/stage0" mutate lib/compiler/quantified-execution.coax --root-only
gate "$work/stage0" test lib/compiler/native-semantics.coax
gate "$work/stage0" mutate lib/compiler/native-semantics.coax --root-only
gate "$work/stage0" test lib/compiler/spirv.coax
gate "$work/stage0" mutate lib/compiler/spirv.coax
gate "$work/stage0" test lib/compiler/shader.coax
gate "$work/stage0" mutate lib/compiler/shader.coax
gate "$work/stage0" test lib/compiler/wgsl.coax
gate "$work/stage0" mutate lib/compiler/wgsl.coax
gate "$work/stage0" test lib/compiler/metal-shader.coax
gate "$work/stage0" mutate lib/compiler/metal-shader.coax --root-only
gate "$work/stage0" test lib/compiler/prover/vcg.coax --library
gate "$work/stage0" mutate lib/compiler/prover/cnf.coax --root-only --library
gate "$work/stage0" mutate lib/compiler/prover/cdcl.coax --root-only --library
gate "$work/stage0" mutate lib/compiler/prover/bitblast.coax --root-only --library
gate "$work/stage0" mutate lib/compiler/prover/omega.coax --root-only --library
gate "$work/stage0" mutate lib/compiler/prover/egraph.coax --root-only --library
gate "$work/stage0" mutate lib/compiler/prover/vcg.coax --root-only --library
gate "$work/stage0" test lib/compiler/prover/ast-driver.coax --library
for pv_pass in ast-dag ast-slice ast-prep-units ast-prep-rw ast-prep ast-cone ast-state ast-ops ast-vcg-leaf ast-vcg ast-cex ast-sum-axioms ast-shrink ast-discharge ast-driver; do
  gate "$work/stage0" mutate "lib/compiler/prover/$pv_pass.coax" --root-only --library
done
gate "$work/stage0" test lib/compiler/passes/trap-elide.coax --library
for tpass in trap-domain trap-scc trap-callee trap-expr trap-var trap-stmt trap-elide; do
  gate "$work/stage0" mutate "lib/compiler/passes/$tpass.coax" --root-only --library
done
gate "$work/stage0" test lib/compiler/ctir/tv_ptx.coax --library
gate "$work/stage0" test lib/compiler/ctir/tv_spirv.coax --library
gate "$work/stage0" mutate lib/compiler/ctir/ir.coax --root-only --library
gate "$work/stage0" mutate lib/compiler/ctir/semantics.coax --root-only --library
gate "$work/stage0" mutate lib/compiler/ctir/lower.coax --root-only --library
gate "$work/stage0" mutate lib/compiler/ctir/tv_llvm.coax --root-only --library
gate "$work/stage0" mutate lib/compiler/ctir/tv_ptx.coax --root-only --library
gate "$work/stage0" mutate lib/compiler/ctir/tv_spirv.coax --root-only --library
for ctir_mod in parse_common parse_llvm parse_arm64 parse_x86_64 parse_ptx ast_lower emit_c_harness emit_spirv emit_ptx lockstep driver; do
  gate "$work/stage0" test "lib/compiler/ctir/$ctir_mod.coax" --library
  gate "$work/stage0" mutate "lib/compiler/ctir/$ctir_mod.coax" --root-only --library
done
for pass in ast-graph emit/spirv-tree emit/shader-tree emit/compute-common emit/compute-scan emit/compute-admit emit/gpu-narrow emit/cuda-emit emit/metal-compute-emit contracts ref-of passes/ref-of-pass passes/linear-pass passes/contracts-pass passes/lease-pass passes/goals-pass stack-bound cache-cutoff cache/canon-hash cache/records eval eval/memory eval/ops eval/shrink eval/lend eval/state eval/core eval/probe eval/exec verify verify/plan verify/mutants verify/runner emit-c emit/c11-runtime emit/c11-types emit/c11-base emit/c11-scan emit/c11-lower emit/c11-body emit/c11-admit emit/c11-checks emit/c11-driver driver driver/errors driver/proto driver/compat driver/query driver/skeleton driver/jobs driver/serve driver/cli-args driver/diagnostics driver/manifest driver/reports driver/ast-build passes/concurrency-pass passes/effects-facts passes/effects-render passes/stack-su passes/sandbox-emit; do
  gate "$work/stage0" test "lib/compiler/$pass.coax" --library
  gate "$work/stage0" mutate "lib/compiler/$pass.coax" --root-only --library
done
"$work/stage0" c lib/compiler/driver/errors.coax --library --header "$work/errors-pass.h" > "$work/errors-pass.c"
cmp bootstrap/errors-pass.c "$work/errors-pass.c"
cmp bootstrap/errors-pass.h "$work/errors-pass.h"
"$work/stage0" c lib/compiler/verify/runner.coax --library --header "$work/verify-pass.h" > "$work/verify-pass.c"
cmp bootstrap/verify-pass.c "$work/verify-pass.c"
cmp bootstrap/verify-pass.h "$work/verify-pass.h"
"$work/stage0" c lib/compiler/driver/jobs.coax --library --header "$work/jobs-pass.h" > "$work/jobs-pass.c"
cmp bootstrap/jobs-pass.c "$work/jobs-pass.c"
cmp bootstrap/jobs-pass.h "$work/jobs-pass.h"
"$work/stage0" c lib/compiler/passes/trap-elide.coax --library --header "$work/trap-elide.h" > "$work/trap-elide.c"
cmp bootstrap/trap-elide.c "$work/trap-elide.c"
cmp bootstrap/trap-elide.h "$work/trap-elide.h"
"$work/stage0" c lib/compiler/driver/cli-args.coax --library --header "$work/cli-args-pass.h" > "$work/cli-args-pass.c"
cmp bootstrap/cli-args-pass.c "$work/cli-args-pass.c"
cmp bootstrap/cli-args-pass.h "$work/cli-args-pass.h"
"$work/stage0" c lib/compiler/driver/diagnostics.coax --library --header "$work/diagnostics-pass.h" > "$work/diagnostics-pass.c"
cmp bootstrap/diagnostics-pass.c "$work/diagnostics-pass.c"
cmp bootstrap/diagnostics-pass.h "$work/diagnostics-pass.h"
"$work/stage0" c lib/compiler/eval/exec.coax --library --header "$work/eval-pass.h" > "$work/eval-pass.c"
cmp bootstrap/eval-pass.c "$work/eval-pass.c"
cmp bootstrap/eval-pass.h "$work/eval-pass.h"
"$work/stage0" c lib/compiler/driver/manifest.coax --library --header "$work/manifest-pass.h" > "$work/manifest-pass.c"
cmp bootstrap/manifest-pass.c "$work/manifest-pass.c"
cmp bootstrap/manifest-pass.h "$work/manifest-pass.h"
gate "$work/stage0" test lib/compiler/lexer.coax
gate "$work/stage0" mutate lib/compiler/lexer.coax
"$work/stage0" c lib/compiler/lexer.coax --library --header "$work/lexer.h" > "$work/lexer.c"
if ! cmp bootstrap/lexer.c "$work/lexer.c" || ! cmp bootstrap/lexer.h "$work/lexer.h"; then
  echo "Lexer seed is stale. Regenerate it with coax/refresh-lexer-seed.sh using a trusted compiler." >&2
  exit 1
fi
gate "$work/stage0" test lib/compiler/sources.coax
gate "$work/stage0" mutate lib/compiler/sources.coax
"$work/stage0" c lib/compiler/sources.coax --library --header "$work/sources.h" > "$work/sources.c"
if ! cmp bootstrap/sources.c "$work/sources.c" || ! cmp bootstrap/sources.h "$work/sources.h"; then
  echo "Source loader seed is stale. Regenerate it with coax/refresh-sources-seed.sh using a trusted compiler." >&2
  exit 1
fi
gate "$work/stage0" test lib/compiler/parser.coax
gate "$work/stage0" mutate lib/compiler/parser.coax
"$work/stage0" c lib/compiler/parser.coax --library --header "$work/parser.h" > "$work/parser.c"
if ! cmp bootstrap/parser.c "$work/parser.c" || ! cmp bootstrap/parser.h "$work/parser.h"; then
  echo "Parser seed is stale. Regenerate it with coax/refresh-parser-seed.sh using a trusted compiler." >&2
  exit 1
fi
gate "$work/stage0" test lib/compiler/checker.coax
gate "$work/stage0" mutate lib/compiler/checker.coax
"$work/stage0" c lib/compiler/checker.coax --library --header "$work/checker.h" > "$work/checker.c"
if ! cmp bootstrap/checker.c "$work/checker.c" || ! cmp bootstrap/checker.h "$work/checker.h"; then
  echo "Checker seed is stale. Regenerate it with coax/refresh-checker-seed.sh using a trusted compiler." >&2
  exit 1
fi
"$work/stage0" c lib/compiler/emit/c11-driver.coax --library --header "$work/emit-c-pass.h" > "$work/emit-c-pass.c"
if ! cmp bootstrap/emit-c-pass.c "$work/emit-c-pass.c" || ! cmp bootstrap/emit-c-pass.h "$work/emit-c-pass.h"; then
  echo "C11 emitter seed is stale. Regenerate bootstrap/emit-c-pass.{c,h} using a trusted compiler." >&2
  exit 1
fi
gate "$work/stage0" test lib/proto/wire.coax
gate "$work/stage0" mutate lib/proto/wire.coax
gate "$work/stage0" test lib/crypto/sha256-kernel.coax
gate "$work/stage0" mutate lib/crypto/sha256-kernel.coax
gate "$work/stage0" test lib/proto/fingerprint.coax
gate "$work/stage0" mutate lib/proto/fingerprint.coax
gate "$work/stage0" test lib/proto/importer.coax
gate "$work/stage0" mutate lib/proto/importer.coax
mkdir -p "$work/stage2" "$work/stage3"
"$work/stage0" c lib/compiler/compiler.coax --library --header "$work/proto_importer.h" > "$work/proto_importer.c"
cp "$work/proto_importer.c" "$work/stage2/proto_importer.c"
cp "$work/proto_importer.h" "$work/stage2/proto_importer.h"
# The compiler's own Coax (lexer, parser, checker, SHA-256) at -O3: it is most
# of a compile's time (#13142, fivelab on a build host: the parser 0.26 s at
# -O1 and 0.10 s at -O3, the checker 1.45 s and 0.60 s). The seeds above stay
# -O1; they only run this bootstrap. Stage 2 recompiles compiler.coax to build
# Stage 3, asserting byte-for-byte fixed-point identity (#34, R25).
( cd "$work/stage2" && "${CC:-cc}" "${c_flags[@]}" -O3 "-fdebug-prefix-map=$PWD=coax-stage" -c proto_importer.c -o proto_importer.o ) &
pid_s2=$!
"${CXX:-c++}" "${host_flags[@]}" -I "$work" -c src/main.cpp -o "$work/driver.o" &
pid_drv=$!
wait "$pid_s2"
wait "$pid_drv"
( cd "$work/stage2" && "${CXX:-c++}" "${host_flags[@]}" -Wl,-S -o coax ../driver.o proto_importer.o ../host_shim.o ${link_flags[@]+"${link_flags[@]}"} )
"$work/stage2/coax" c lib/compiler/compiler.coax --library --header "$work/stage3/proto_importer.h" > "$work/stage3/proto_importer.c"
cmp -s "$work/stage2/proto_importer.c" "$work/stage3/proto_importer.c" || { echo 'coax bootstrap: Stage 2 vs Stage 3 emitted C diverged' >&2; exit 1; }
cmp -s "$work/stage2/proto_importer.h" "$work/stage3/proto_importer.h" || { echo 'coax bootstrap: Stage 2 vs Stage 3 emitted header diverged' >&2; exit 1; }
( cd "$work/stage3" && "${CC:-cc}" "${c_flags[@]}" -O3 "-fdebug-prefix-map=$PWD=coax-stage" -c proto_importer.c -o proto_importer.o )
cmp -s "$work/stage2/proto_importer.o" "$work/stage3/proto_importer.o" || { echo 'coax bootstrap: Stage 2 vs Stage 3 object diverged' >&2; exit 1; }
( cd "$work/stage3" && "${CXX:-c++}" "${host_flags[@]}" -Wl,-S -o coax ../driver.o proto_importer.o ../host_shim.o ${link_flags[@]+"${link_flags[@]}"} )
if [[ "$(uname -s)" == Darwin ]]; then
  ( cd "$work/stage2" && strip -o coax.stripped coax )
  ( cd "$work/stage3" && strip -o coax.stripped coax )
else
  ( cd "$work/stage2" && strip --strip-all -o coax.stripped coax )
  ( cd "$work/stage3" && strip --strip-all -o coax.stripped coax )
fi
cmp -s "$work/stage2/coax.stripped" "$work/stage3/coax.stripped" || { echo 'coax bootstrap: Stage 2 vs Stage 3 stripped binary diverged' >&2; exit 1; }
cp "$work/stage3/coax" "$work/coax"
gate "$work/coax" test lib/compiler/budget.coax
gate "$work/coax" test lib/compiler/strict-math.coax --library
"$work/coax" c lib/compiler/strict-math.coax --library --header "$work/final-strict-math.h" > "$work/final-strict-math.c"
cmp bootstrap/strict-math.c "$work/final-strict-math.c"
cmp bootstrap/strict-math.h "$work/final-strict-math.h"
"$work/coax" c lib/compiler/budget.coax --library --header "$work/final-budget.h" > "$work/final-budget.c"
cmp bootstrap/budget.c "$work/final-budget.c"
cmp bootstrap/budget.h "$work/final-budget.h"
gate "$work/coax" test lib/compiler/check-domains.coax
"$work/coax" c lib/compiler/check-domains.coax --library --header "$work/final-check-domains.h" > "$work/final-check-domains.c"
cmp bootstrap/check-domains.c "$work/final-check-domains.c"
cmp bootstrap/check-domains.h "$work/final-check-domains.h"
gate "$work/coax" test lib/compiler/profiles.coax
"$work/coax" c lib/compiler/profiles.coax --library --header "$work/final-profiles.h" > "$work/final-profiles.c"
cmp bootstrap/profiles.c "$work/final-profiles.c"
cmp bootstrap/profiles.h "$work/final-profiles.h"
gate "$work/coax" test lib/compiler/provenance.coax
"$work/coax" c lib/compiler/provenance.coax --library --header "$work/final-provenance.h" > "$work/final-provenance.c"
cmp "$work/provenance.c" "$work/final-provenance.c"
cmp "$work/provenance.h" "$work/final-provenance.h"
"${CC:-cc}" "${c_flags[@]}" -I "$work" "$work/provenance.c" provenance-bridge.c -o "$work/provenance-check" ${link_flags[@]+"${link_flags[@]}"}
gate "$work/coax" test lib/compiler/mutation-schedule.coax
"$work/coax" c lib/compiler/mutation-schedule.coax --library --header "$work/final-mutation-schedule.h" > "$work/final-mutation-schedule.c"
cmp bootstrap/mutation-schedule.c "$work/final-mutation-schedule.c"
cmp bootstrap/mutation-schedule.h "$work/final-mutation-schedule.h"
gate "$work/coax" test lib/compiler/lexer.coax
gate "$work/coax" test lib/compiler/parser.coax
gate "$work/coax" test lib/compiler/checker.coax
gate "$work/coax" test lib/compiler/sources.coax
gate "$work/coax" test lib/compiler/syscalls.coax
gate "$work/coax" test lib/compiler/native-checks.coax
gate "$work/coax" test lib/compiler/native-execution.coax
gate "$work/coax" test lib/compiler/quantified-execution.coax
gate "$work/coax" test lib/compiler/native-semantics.coax
gate "$work/coax" test lib/compiler/prover/vcg.coax --library
gate "$work/coax" test lib/compiler/prover/ast-driver.coax --library
gate "$work/coax" test lib/compiler/passes/trap-elide.coax --library
gate "$work/coax" test lib/compiler/ctir/tv_ptx.coax --library
gate "$work/coax" test lib/compiler/ctir/tv_spirv.coax --library
for ctir_mod in parse_common parse_llvm parse_arm64 parse_x86_64 parse_ptx ast_lower emit_c_harness emit_spirv emit_ptx lockstep driver; do
  gate "$work/coax" test "lib/compiler/ctir/$ctir_mod.coax" --library
done
for pass in ast-graph emit/spirv-tree emit/shader-tree emit/compute-common emit/compute-scan emit/compute-admit emit/gpu-narrow emit/cuda-emit emit/metal-compute-emit contracts ref-of passes/ref-of-pass passes/linear-pass passes/contracts-pass passes/lease-pass passes/goals-pass stack-bound cache-cutoff cache/canon-hash cache/records eval eval/memory eval/ops eval/shrink eval/lend eval/state eval/core eval/probe eval/exec verify verify/plan verify/mutants verify/runner emit-c emit/c11-runtime emit/c11-types emit/c11-base emit/c11-scan emit/c11-lower emit/c11-body emit/c11-admit emit/c11-checks emit/c11-driver driver driver/errors driver/proto driver/compat driver/query driver/skeleton driver/jobs driver/serve driver/cli-args driver/diagnostics driver/manifest driver/reports driver/ast-build passes/concurrency-pass passes/effects-facts passes/effects-render passes/stack-su passes/sandbox-emit; do
  gate "$work/coax" test "lib/compiler/$pass.coax" --library
done
"$work/coax" c lib/compiler/driver/errors.coax --library --header "$work/final-errors-pass.h" > "$work/final-errors-pass.c"
cmp bootstrap/errors-pass.c "$work/final-errors-pass.c"
cmp bootstrap/errors-pass.h "$work/final-errors-pass.h"
"$work/coax" c lib/compiler/verify/runner.coax --library --header "$work/final-verify-pass.h" > "$work/final-verify-pass.c"
cmp bootstrap/verify-pass.c "$work/final-verify-pass.c"
cmp bootstrap/verify-pass.h "$work/final-verify-pass.h"
"$work/coax" c lib/compiler/driver/jobs.coax --library --header "$work/final-jobs-pass.h" > "$work/final-jobs-pass.c"
cmp bootstrap/jobs-pass.c "$work/final-jobs-pass.c"
cmp bootstrap/jobs-pass.h "$work/final-jobs-pass.h"
"$work/coax" c lib/compiler/passes/trap-elide.coax --library --header "$work/final-trap-elide.h" > "$work/final-trap-elide.c"
cmp bootstrap/trap-elide.c "$work/final-trap-elide.c"
cmp bootstrap/trap-elide.h "$work/final-trap-elide.h"
"$work/coax" c lib/compiler/driver/cli-args.coax --library --header "$work/final-cli-args-pass.h" > "$work/final-cli-args-pass.c"
cmp bootstrap/cli-args-pass.c "$work/final-cli-args-pass.c"
cmp bootstrap/cli-args-pass.h "$work/final-cli-args-pass.h"
"$work/coax" c lib/compiler/driver/diagnostics.coax --library --header "$work/final-diagnostics-pass.h" > "$work/final-diagnostics-pass.c"
cmp bootstrap/diagnostics-pass.c "$work/final-diagnostics-pass.c"
cmp bootstrap/diagnostics-pass.h "$work/final-diagnostics-pass.h"
"$work/coax" c lib/compiler/eval/exec.coax --library --header "$work/final-eval-pass.h" > "$work/final-eval-pass.c"
cmp bootstrap/eval-pass.c "$work/final-eval-pass.c"
cmp bootstrap/eval-pass.h "$work/final-eval-pass.h"
"$work/coax" c lib/compiler/driver/manifest.coax --library --header "$work/final-manifest-pass.h" > "$work/final-manifest-pass.c"
cmp bootstrap/manifest-pass.c "$work/final-manifest-pass.c"
cmp bootstrap/manifest-pass.h "$work/final-manifest-pass.h"
"$work/coax" c lib/compiler/lexer.coax --library --header "$work/final-lexer.h" > "$work/final-lexer.c"
cmp bootstrap/lexer.c "$work/final-lexer.c"
"$work/coax" c lib/compiler/parser.coax --library --header "$work/final-parser.h" > "$work/final-parser.c"
cmp bootstrap/parser.c "$work/final-parser.c"
"$work/coax" c lib/compiler/checker.coax --library --header "$work/final-checker.h" > "$work/final-checker.c"
cmp bootstrap/checker.c "$work/final-checker.c"
cmp bootstrap/checker.h "$work/final-checker.h"
"$work/coax" c lib/compiler/sources.coax --library --header "$work/final-sources.h" > "$work/final-sources.c"
cmp bootstrap/sources.c "$work/final-sources.c"
cmp bootstrap/sources.h "$work/final-sources.h"
"$work/coax" c lib/compiler/emit/c11-driver.coax --library --header "$work/final-emit-c-pass.h" > "$work/final-emit-c-pass.c"
cmp bootstrap/emit-c-pass.c "$work/final-emit-c-pass.c"
cmp bootstrap/emit-c-pass.h "$work/final-emit-c-pass.h"
COAX_RELEASE_COMPILER="$PWD/$work/coax" ../scripts/coax-release.sh --check --binary "$PWD/$work/coax"
# Publish only a fully checked build. C/header remain available for native tests.
cp "$work/lexer.c" bin/lexer.c
cp "$work/profiles.c" bin/profiles.c
cp "$work/profiles.h" bin/profiles.h
cp "$work/check-domains.c" bin/check-domains.c
cp "$work/check-domains.h" bin/check-domains.h
cp "$work/lexer.h" bin/lexer.h
cp "$work/parser.c" bin/parser.c
cp "$work/parser.h" bin/parser.h
cp "$work/checker.c" bin/checker.c
cp "$work/checker.h" bin/checker.h
cp "$work/sources.c" bin/sources.c
cp "$work/sources.h" bin/sources.h
cp "$work/proto_runtime.inc" bin/proto_runtime.inc
cp "$work/proto_importer.c" bin/proto_importer.c
cp "$work/proto_importer.h" bin/proto_importer.h
cp "$work/mutation-survivors" bin/mutation-survivors
# A record is published only after both bootstrap stages and all mandatory
# compiler gates pass, and only if the exact inputs stayed unchanged.
[[ "$(./provenance.sh fingerprint "$root")" == "$input_identity" ]] || { echo 'compiler inputs changed during bootstrap' >&2; exit 1; }
./provenance.sh write "$root" "$work/coax" "$work/provenance-check" "$work/provenance.record" "$input_identity"
./provenance.sh verify "$root" "$work/coax" "$work/provenance-check" "$work/provenance.record"
mv "$work/coax" bin/coax
mv "$work/provenance-check" bin/provenance-check
mv "$work/provenance.record" bin/provenance.record
rm -rf "$work"
trap - EXIT
