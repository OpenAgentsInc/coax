#!/usr/bin/env bash
# Build coax0 to coax/bin/coax: pure-C11 self-hosted Coax compiler driver
# (coax/bootstrap/coax-driver.{c,h} + coax/src/host_shim.c, 0 C++ dependencies).
# Internal 3-stage fixed-point bootstrap, run on an isolated source snapshot.
set -euo pipefail
replay_input=""
if [[ $# == 3 && "$1" == --private-replay-checker-cache ]]; then
  replay_input="$2"
  export COAX_CHECKER_MUTATION_SHARDS="$3"
elif [[ $# != 1 || "$1" != --private-snapshot ]]; then
  echo 'internal private-snapshot bootstrap: use coax/build.sh' >&2; exit 2
fi
export LC_ALL=C COAX_SERVE=0 COAX_JOBS_LOAD="${COAX_JOBS_LOAD:-0}" COAX_JOBS_BUDGET="${COAX_JOBS_BUDGET:-18}" COAX_MUTATE_JOBS="${COAX_MUTATE_JOBS:-3}"
cd "$(dirname "$0")"
cd "$(pwd -P)"
root="$(cd .. && pwd -P)"
if command -v shasum > /dev/null 2>&1; then sha_cmd=(shasum -a 256)
else sha_cmd=(sha256sum); fi
sha() { "${sha_cmd[@]}" | awk '{print $1}'; }
input_identity="$(./provenance.sh fingerprint "$root")"
mkdir -p bin

c_flags=(-std=c11 -O1 -g -ffp-contract=off)
if [[ -n "${COAX_HOST_TARGET:-}" ]]; then c_flags+=(-target "$COAX_HOST_TARGET"); fi
# Extra link flags for the executables (stage0, coax, provenance-check):
# published Linux builds link statically (COAX_LDFLAGS=-static), so one
# build runs on any Linux of its architecture (coax/RELEASE.md, Published builds).
read -r -a link_flags <<< "${COAX_LDFLAGS:-}"
sys_libs=(-lm -pthread)
if [[ "$(uname -s)" == Darwin ]]; then sys_libs=(-lm); fi

emit_c_char_array() {
  printf 'static const char %s[] = {\n' "$1"; shift
  od -An -tu1 -v "$@" | awk '{ for (i = 1; i <= NF; i++) printf "%s,", ($i > 127 ? "(char)" $i : $i); if (NF) printf "\n" } END { printf "0};\n" }'
}

emit_c_string_inc() {
  sed 's/\\/\\\\/g; s/"/\\"/g; s/^/"/; s/$/\\n"/' "$1"
}

compile_split_c() {
  local src="$1" out_dir="$2" base="$3" opt="$4" prefix_flag="$5"
  mkdir -p "$out_dir/parts"
  local ids pids=() id extra_flags=()
  [[ -z "$prefix_flag" ]] || extra_flags+=("$prefix_flag")
  ids="$(awk -v dir="$out_dir/parts" -v base="$base" '
    /^\/\* coax-unit [A-Za-z0-9]+ \*\/$/ { if (f) close(f); f = dir "/" base ".u" $3 ".c"; print "#include \"" base ".prelude.h\"" > f; print $3; next }
    { if (f) print > f; else print > (dir "/" base ".prelude.h") }' "$src")"
  split_objs=()
  if [[ -z "$ids" ]]; then
    "${CC:-cc}" "${c_flags[@]}" "$opt" -g0 -w ${extra_flags[@]+"${extra_flags[@]}"} -c "$src" -o "$out_dir/$base.o"
    split_objs+=("$out_dir/$base.o")
  else
    for id in $ids; do
      "${CC:-cc}" "${c_flags[@]}" "$opt" -g0 -w ${extra_flags[@]+"${extra_flags[@]}"} -I "$out_dir/parts" -c "$out_dir/parts/$base.u$id.c" -o "$out_dir/$base.u$id.o" &
      pids+=("$!")
      split_objs+=("$out_dir/$base.u$id.o")
    done
    for id in "${pids[@]}"; do wait "$id"; done
  fi
}

# Stage0 has the language frontend and compiler passes, with proto runtime
# sources deliberately withheld until Stage 2 links the checked Coax importer.
./check-proto-cap.sh lib/proto/wire.coax lib/proto/importer.coax
if [[ -n "$replay_input" ]]; then
  replay_input="$(cd "$replay_input" && pwd -P)"
  for artifact in stage0 stage0.record; do
    [[ -f "$replay_input/$artifact" && ! -L "$replay_input/$artifact" ]] || { echo "coax bootstrap: missing retained $artifact" >&2; exit 1; }
  done
  work="$(mktemp -d bin/.replay-XXXXXXXX)"
  trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$work"' EXIT
  cp "$replay_input/stage0" "$work/stage0"
else
  work="bin/.bootstrap-$$"
  mkdir -p "$work"
  trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$work"' EXIT
  {
    emit_c_char_array PROTO_CORE_SOURCE lib/proto/wire.coax
    emit_c_char_array PROTO_MEMORY_SOURCE lib/proto/memory.coax
    emit_c_char_array PROTO_IMPORTER_SOURCE lib/proto/importer.coax
    emit_c_char_array PROTO_FINGERPRINT_SOURCE lib/crypto/sha256-kernel.coax lib/proto/fingerprint.coax
  } > "$work/proto_runtime.inc" &
  pid_proto_inc=$!
  "${CC:-cc}" "${c_flags[@]}" -O1 -DCOAX_PURE_C11_DRIVER -I bootstrap -I src -c src/host_shim.c -o "$work/stage0_shim.o" &
  pid_s0_shim=$!
  compile_split_c bootstrap/coax-driver.c "$work/stage0-objs" driver -O1 ""
  wait "$pid_s0_shim" "$pid_proto_inc"
  "${CC:-cc}" "${c_flags[@]}" -O1 -o "$work/stage0" "$work/stage0_shim.o" "${split_objs[@]}" "${sys_libs[@]}" ${link_flags[@]+"${link_flags[@]}"}
fi

# Gate results. A passing stage0 gate is kept in $COAX_GATE_CACHE (default
# ~/.cache/coax-gates/) under a key that hashes stage0's inputs, the gate's
# command and the bytes of every source the gate reads (`stage0 deps`).
gate_cache_root="${COAX_GATE_CACHE:-$HOME/.cache/coax-gates}"
gate_cache="$gate_cache_root"
[[ -z "${COAX_BUILD_FRESH:-}" ]] || gate_cache=""
stage0_identity() {
  local path
  {
    printf 'coax-stage0-c11-v1\0'
    find src bootstrap -type f -print0 | sort -z | xargs -0 "${sha_cmd[@]}" | awk '{ sub(/^[\\]/, "", $1); print $1 }'
    printf 'flags\0%s\0' "${c_flags[*]}"
    printf 'cc\0%s\0%s\0' "$(command -v "${CC:-cc}")" "$("${CC:-cc}" --version)"
    printf 'host\0%s\0%s\0' "$(uname -s)" "$(uname -m)"
    if [[ "$(uname -s)" == Darwin ]]; then printf 'sdk\0%s\0%s\0' "$(xcrun --show-sdk-path)" "$(xcrun --show-sdk-version)"; fi
    for path in COAX_CC COAX_LDFLAGS COAX_HOST_TARGET SDKROOT MACOSX_DEPLOYMENT_TARGET IPHONEOS_DEPLOYMENT_TARGET DEVELOPER_DIR CPATH C_INCLUDE_PATH LIBRARY_PATH; do
      printf '%s\0%s\0' "$path" "${!path-}"
    done
  } | sha
}

closure_file="" closure=""
gate_key() {
  local deps path list files=()
  key=""
  if [[ "$closure_file" != "$3" ]]; then
    closure_file="$3" closure=""
    deps="$("$work/stage0" deps "$3" 2> /dev/null)" || return 0
    list="$(printf '%s' "$deps" | tr -d '\n' | sed -n 's/.*"sources":\[\(.*\)\],"descriptors":\[\(.*\)\]}$/\1,\2/p' | tr ',' '\n' | sed -e 's/^"//' -e 's/"$//')"
    [[ -n "$list" ]] || return 0
    while IFS= read -r path; do
      [[ -z "$path" ]] && continue
      [[ -f "$path" && ! -L "$path" ]] || return 0
      files+=("$path")
    done <<< "$list"
    [[ ${#files[@]} -gt 0 ]] || return 0
    closure="$({
      printf '%s\0' "${deps//"$root"\//}"
      "${sha_cmd[@]}" "${files[@]}" | awk '{ sub(/^[\\]/, "", $1); print $1 }'
    } | sha)"
  fi
  [[ -n "$closure" ]] || return 0
  key="$({ printf 'coax-gate-c11-v1\0%s\0%s\0' "$stage0_id" "$closure"; printf '%s\0' "${@:2}"; } | sha)"
}

mutation_changed="${COAX_MUTATION_CHANGED:-strict}"
: > "$work/mutation-survivors"
judge() {   # judge LABEL SURVIVORS: 0 when none of them gates
  local gating lbl_tmp="$2.labelled"
  sed "s|^|$1: |" "$2" > "$lbl_tmp"
  if gating="$(./mutation-gate.sh verdict "$mutation_changed" "$lbl_tmp")"; then
    rm -f "$lbl_tmp"
    echo "coax bootstrap: $(wc -l < "$2" | tr -d ' ') survivor(s) the change did not cause, reported, not gating: $1"
    sed "s|^|$1: |" "$2" >> "$work/mutation-survivors"
    return 0
  fi
  rm -f "$lbl_tmp"
  if [[ "$mutation_changed" == strict ]]; then echo "coax bootstrap: surviving mutants stop the build, the full mutation check ($1):" >&2
  else echo "coax bootstrap: surviving mutants on changed lines stop the build ($1):" >&2; fi
  printf '%s\n' "$gating" | sed 's/^/  /' >&2
  return 1
}

invoke_gate() {
  if [[ $# == 3 && "$1" == "$work/stage0" && "$2" == mutate && "$3" == lib/compiler/checker.coax ]]; then
    gate_key "$@"
    [[ -n "$closure" ]] || { echo 'coax bootstrap: cannot bind checker shard source closure' >&2; return 1; }
    if [[ -n "${COAX_CHECKER_MUTATION_SHARDS:-}" ]]; then
      ./bootstrap-mutation-shards.sh "$COAX_CHECKER_MUTATION_SHARDS" "$1" "$closure" "$3"
    else
      local sdir nsh="${COAX_CHECKER_AUTO_SHARDS:-4}" s spids=() src_rc=0 kargs=() comp_sha rec_sha
      sdir="$(mktemp -d "$work/checker-shards.XXXXXXXX")"
      if [[ -n "$gate_cache_root" ]] && mkdir -p "$gate_cache_root/killers" 2> /dev/null; then
        kargs=(--killers "$gate_cache_root/killers/$(printf '%s\0' "${@:3}" | sha)")
      fi
      for (( s = 1; s <= nsh; s++ )); do
        "$1" mutate "$3" --shard "$s/$nsh" ${kargs[@]+"${kargs[@]}"} > "$sdir/$s.rec" &
        spids+=("$!")
      done
      for s in "${spids[@]}"; do wait "$s" || src_rc=1; done
      if [[ "$src_rc" != 0 ]]; then rm -rf "$sdir"; return 1; fi
      comp_sha="$(sha < "$1")"
      {
        printf 'coax-bootstrap-shards-v1\ncompiler\t%s\nclosure\t%s\nentry\t%s\n' "$comp_sha" "$closure" "$3"
        for (( s = 1; s <= nsh; s++ )); do
          rec_sha="$(sha < "$sdir/$s.rec")"
          printf 'record\t%s\t%s\n' "$rec_sha" "$sdir/$s.rec"
        done
      } > "$sdir/proof.manifest"
      ./bootstrap-mutation-shards.sh "$sdir/proof.manifest" "$1" "$closure" "$3" || src_rc=$?
      rm -rf "$sdir"
      return "$src_rc"
    fi
  elif [[ "$1" == "$work/stage0" && "$2" == mutate && ( "$3" == lib/compiler/emit/c11-driver.coax || "$3" == lib/compiler/emit/c11-checks.coax || "$3" == lib/compiler/prover/ast-vcg.coax || "$3" == lib/compiler/prover/ast-driver.coax || "$3" == lib/compiler/ctir/tv_llvm.coax ) ]]; then
    local sdir nsh="${COAX_CHECKER_AUTO_SHARDS:-4}" s spids=() all_recs=1 src_rc=0 kargs=() margs=()
    sdir="$(mktemp -d "$work/emit-shards.XXXXXXXX")"
    if [[ -n "$gate_cache_root" ]] && mkdir -p "$gate_cache_root/killers" 2> /dev/null; then
      kargs=(--killers "$gate_cache_root/killers/$(printf '%s\0' "${@:3}" | sha)")
    fi
    for (( s = 1; s <= nsh; s++ )); do
      COAX_NATIVE_CHECKS_PARTS=4 "$@" --shard "$s/$nsh" ${kargs[@]+"${kargs[@]}"} > "$sdir/$s.rec" 2> "$sdir/$s.err" &
      spids+=("$!")
      margs+=(--merge "$sdir/$s.rec")
    done
    for s in "${spids[@]}"; do wait "$s" || true; done
    for (( s = 1; s <= nsh; s++ )); do
      [[ -s "$sdir/$s.rec" ]] || all_recs=0
    done
    if [[ "$all_recs" == 1 ]]; then
      "$@" "${margs[@]}" || src_rc=$?
    else
      for (( s = 1; s <= nsh; s++ )); do [[ ! -s "$sdir/$s.err" ]] || cat "$sdir/$s.err" >&2; done
      src_rc=1
    fi
    rm -rf "$sdir"
    return "$src_rc"
  elif [[ "$1" == "$work/stage0" && "$2" == mutate && -n "$gate_cache_root" ]] && mkdir -p "$gate_cache_root/killers" 2> /dev/null; then
    "$@" --killers "$gate_cache_root/killers/$(printf '%s\0' "${@:3}" | sha)"
  else
    "$@"
  fi
}

gate() {
  local start=$SECONDS label="${*//"$work"\//}" key="" gtmp
  if [[ "$2" == mutate && "${COAX_MUTATION:-1}" == 0 ]]; then echo "coax bootstrap: skipped  $label (COAX_MUTATION=0)"; return 0; fi
  gtmp="$(mktemp "$work/gate.XXXXXXXX")"
  if [[ -n "$gate_cache" && "$1" == "$work/stage0" && ( "$2" == test || "$2" == mutate ) ]]; then
    gate_key "$@"
    if [[ -n "$key" && -f "$gate_cache/$key" ]]; then
      sed -n 's/^survivor //p' "$gate_cache/$key" > "$gtmp.surv"
      if [[ ! -s "$gtmp.surv" ]]; then rm -f "$gtmp" "$gtmp.surv"; echo "coax bootstrap: reused   $label"; return 0; fi
      echo "coax bootstrap: reused   $label (with survivors)"
      local jrc=0
      judge "$label" "$gtmp.surv" || jrc=$?
      rm -f "$gtmp" "$gtmp.surv"
      return "$jrc"
    fi
  fi
  if invoke_gate "$@" > "$gtmp.log" 2>&1; then
    rm -f "$gtmp" "$gtmp.log"
    echo "coax bootstrap: $(printf '%5d' $((SECONDS - start))) s  $label"
    if [[ -n "$key" ]] && mkdir -p "$gate_cache" 2> /dev/null; then
      local ktmp
      ktmp="$(mktemp "$gate_cache/.$key.XXXXXXXX")" && printf '%s\n' "$label" > "$ktmp" && mv "$ktmp" "$gate_cache/$key"
    fi
    return 0
  fi
  if [[ "$2" == mutate ]] && ./mutation-gate.sh survivors < "$gtmp.log" > "$gtmp.surv"; then
    rm -f "$gtmp.log"
    echo "coax bootstrap: $(printf '%5d' $((SECONDS - start))) s  $label"
    if [[ -n "$key" ]] && mkdir -p "$gate_cache" 2> /dev/null; then
      local ktmp
      ktmp="$(mktemp "$gate_cache/.$key.XXXXXXXX")" && { printf '%s\n' "$label"; sed 's/^/survivor /' "$gtmp.surv"; } > "$ktmp" && mv "$ktmp" "$gate_cache/$key"
    fi
    local jrc=0
    judge "$label" "$gtmp.surv" || jrc=$?
    rm -f "$gtmp" "$gtmp.surv"
    return "$jrc"
  fi
  cat "$gtmp.log" >&2
  rm -f "$gtmp" "$gtmp.log" "$gtmp.surv"
  return 1
}

# Bounded FIFO worker pool for independent test and C-seed comparison gates.
# Preserves exact submission-order logging and non-zero failure propagation.
batch_max="${COAX_BOOTSTRAP_JOBS:-16}"
batch_pids=() batch_outs=() batch_errs=() batch_seq=0 batch_rc=0
batch_reap_idx() {
  local idx="$1" pid="${batch_pids[$1]}" out="${batch_outs[$1]}" err="${batch_errs[$1]}" rc=0 k npids=() nouts=() nerrs=()
  for (( k = 0; k < ${#batch_pids[@]}; k++ )); do
    if (( k != idx )); then
      npids+=("${batch_pids[$k]}")
      nouts+=("${batch_outs[$k]}")
      nerrs+=("${batch_errs[$k]}")
    fi
  done
  batch_pids=(${npids[@]+"${npids[@]}"})
  batch_outs=(${nouts[@]+"${nouts[@]}"})
  batch_errs=(${nerrs[@]+"${nerrs[@]}"})
  wait "$pid" || rc=$?
  [[ ! -s "$out" ]] || cat "$out"
  [[ ! -s "$err" ]] || cat "$err" >&2
  rm -f "$out" "$err"
  return "$rc"
}
batch_flush_one() {
  local bi
  while true; do
    for (( bi = 0; bi < ${#batch_pids[@]}; bi++ )); do
      if ! kill -0 "${batch_pids[$bi]}" 2> /dev/null; then
        batch_reap_idx "$bi"
        return $?
      fi
    done
    sleep 0.05
  done
}
batch_add() {
  while (( ${#batch_pids[@]} >= batch_max )); do
    batch_flush_one || batch_rc=1
  done
  batch_seq=$((batch_seq + 1))
  local out="$work/batch-$batch_seq.out" err="$work/batch-$batch_seq.err"
  ( "$@" ) > "$out" 2> "$err" &
  batch_pids+=("$!")
  batch_outs+=("$out")
  batch_errs+=("$err")
}
batch_wait() {
  while (( ${#batch_pids[@]} > 0 )); do
    batch_flush_one || batch_rc=1
  done
  [[ "$batch_rc" == 0 ]] || exit 1
}

emit_provenance() {
  "$1" c lib/compiler/provenance.coax --library --header "$2" > "$3"
}

check_seed_pair() {
  local comp="$1" src="$2" seed="$3" prefix="$4" stale_msg="${5:-}"
  "$comp" c "$src" --library --header "$work/$prefix$seed.h" > "$work/$prefix$seed.c"
  if ! cmp -s "bootstrap/$seed.c" "$work/$prefix$seed.c" || ! cmp -s "bootstrap/$seed.h" "$work/$prefix$seed.h"; then
    if [[ -n "$stale_msg" ]]; then echo "$stale_msg" >&2
    else echo "Seed bootstrap/$seed.{c,h} is stale against $src." >&2; fi
    return 1
  fi
  if [[ "$seed" == strict-math || "$seed" == transaction-runtime ]]; then
    emit_c_string_inc "$work/$prefix$seed.c" > "$work/$prefix$seed.inc"
    if ! cmp -s "bootstrap/$seed.inc" "$work/$prefix$seed.inc"; then
      echo "Seed bootstrap/$seed.inc is stale against $src." >&2
      return 1
    fi
  fi
}

stage0_id="$(stage0_identity)"
if [[ -n "$replay_input" ]]; then
  {
    IFS= read -r saved_schema; IFS= read -r saved_stage0; IFS= read -r saved_binary; IFS= read -r saved_input
    if IFS= read -r extra || [[ -n "${extra:-}" ]]; then echo 'coax bootstrap: malformed retained stage0 record' >&2; exit 1; fi
  } < "$replay_input/stage0.record"
  [[ "$saved_schema" == coax-stage0-artifact-v1 && "$saved_stage0" == "$stage0_id" && "$saved_binary" == "$(sha < "$work/stage0")" && "$saved_input" == "$input_identity" ]] || { echo 'coax bootstrap: retained stage0 binary or input identity differs' >&2; exit 1; }
  gate "$work/stage0" mutate lib/compiler/checker.coax
  exit 0
fi

printf 'coax-stage0-artifact-v1\n%s\n%s\n%s\n' "$stage0_id" "$(sha < "$work/stage0")" "$input_identity" > "$work/stage0.record"

# Validate release metadata before expensive compiler gates.
batch_add gate "$work/stage0" test release-model.coax
batch_add gate "$work/stage0" test changelog-model.coax
batch_wait
gate "$work/stage0" mutate release-model.coax
gate "$work/stage0" mutate changelog-model.coax --root-only
COAX_RELEASE_COMPILER="$PWD/$work/stage0" ../scripts/coax-release.sh --check

mkdir -p "$work/stage2" "$work/stage3"
driver_split_args=(--split 16)
if [[ -f bootstrap/coax-driver.c ]] && grep -q '^/\* coax-unit ' bootstrap/coax-driver.c; then
  parsed_split="$(sed -n '1s/.*(coax c --split \([0-9][0-9]*\)).*/\1/p' bootstrap/coax-driver.c)"
  [[ -z "$parsed_split" ]] || driver_split_args=(--split "$parsed_split")
fi

authority_passes=(
  emit/c11-driver emit/c11-checks emit/c11-body cache/canon-hash emit/c11-types
  emit/c11-lower passes/sandbox-emit eval/exec emit/c11-admit eval/probe
  eval/core eval/shrink emit/compute-admit cache/records passes/stack-su
  passes/goals-pass passes/effects-facts passes/effects-render passes/lease-pass
  driver/query driver/reports eval/state emit/c11-scan emit/c11-base
  driver/compat driver/proto emit/metal-compute-emit emit/cuda-emit
  ast-graph emit/spirv-tree emit/shader-tree emit/compute-common emit/compute-scan
  emit/gpu-narrow
  contracts ref-of passes/ref-of-pass passes/linear-pass passes/contracts-pass
  stack-bound cache-cutoff
  eval eval/memory eval/ops eval/lend
  verify verify/plan verify/mutants verify/runner
  emit-c emit/c11-runtime
  driver driver/errors driver/skeleton
  driver/jobs driver/serve driver/cli-args driver/diagnostics driver/manifest
  driver/ast-build driver/source-compose driver/check-reuse
  driver/pipeline passes/concurrency-pass
  cache/store passes/effect-services
)
ctir_mods=(parse_common parse_llvm parse_arm64 parse_x86_64 parse_ptx ast_lower emit_c_harness emit_spirv emit_ptx lockstep driver)

# Stage 0 parallel test + standalone C11 seed comparison gates (longest jobs first).
# Note: every check_seed_pair / emit_provenance runs `coax c ... --library`
# (checked arithmetic), which already executes 100% of that #authority unit's checks.
emit_proto_importer() {
  "$1" c lib/compiler/proto-bundle.coax --library --header "$2" > "$3"
}
batch_add check_seed_pair "$work/stage0" lib/compiler/checker.coax checker "" "Checker seed is stale. Regenerate it with coax/refresh-checker-seed.sh using a trusted compiler."
batch_add check_seed_pair "$work/stage0" lib/compiler/eval/exec.coax eval-pass ""
batch_add check_seed_pair "$work/stage0" lib/compiler/parser.coax parser "" "Parser seed is stale. Regenerate it with coax/refresh-parser-seed.sh using a trusted compiler."
batch_add check_seed_pair "$work/stage0" lib/compiler/sources.coax sources "" "Source loader seed is stale. Regenerate it with coax/refresh-sources-seed.sh using a trusted compiler."
batch_add check_seed_pair "$work/stage0" lib/compiler/lexer.coax lexer "" "Lexer seed is stale. Regenerate it with coax/refresh-lexer-seed.sh using a trusted compiler."
batch_add emit_proto_importer "$work/stage0" "$work/proto_importer.h" "$work/proto_importer.c"
batch_add check_seed_pair "$work/stage0" lib/compiler/strict-math.coax strict-math ""
batch_add check_seed_pair "$work/stage0" lib/compiler/transaction-runtime.coax transaction-runtime ""
batch_add check_seed_pair "$work/stage0" lib/compiler/budget.coax budget ""
batch_add check_seed_pair "$work/stage0" lib/compiler/check-domains.coax check-domains ""
batch_add check_seed_pair "$work/stage0" lib/compiler/profiles.coax profiles ""
batch_add emit_provenance "$work/stage0" "$work/provenance.h" "$work/provenance.c"
batch_add check_seed_pair "$work/stage0" lib/compiler/mutation-schedule.coax mutation-schedule ""
batch_add gate "$work/stage0" test lib/compiler/quantity.coax
if [[ "${COAX_MUTATION:-1}" != 0 ]]; then
  batch_add gate "$work/stage0" test lib/compiler/strict-math.coax --library
fi
batch_add gate "$work/stage0" test lib/proto/wire.coax
batch_add gate "$work/stage0" test lib/crypto/sha256-kernel.coax
batch_add gate "$work/stage0" test lib/proto/fingerprint.coax
batch_add gate "$work/stage0" test lib/proto/importer.coax
batch_wait

# Stage 0 parallel mutation gates (when COAX_MUTATION != 0).
if [[ "${COAX_MUTATION:-1}" != 0 ]]; then
  saved_bmax="$batch_max"
  batch_max="${COAX_MUTATION_BATCH_JOBS:-6}"
  batch_add gate "$work/stage0" mutate lib/compiler/emit/c11-driver.coax --root-only --library
  batch_add gate "$work/stage0" mutate lib/compiler/emit/c11-checks.coax --root-only --library
  batch_add gate "$work/stage0" mutate lib/compiler/checker.coax
  batch_add gate "$work/stage0" mutate lib/compiler/prover/ast-vcg.coax --root-only --library
  batch_add gate "$work/stage0" mutate lib/compiler/prover/ast-driver.coax --root-only --library
  batch_add gate "$work/stage0" mutate lib/compiler/ctir/tv_llvm.coax --root-only --library
  for heavy_first in emit/c11-types emit/c11-body emit/c11-lower eval/shrink prover/ast-shrink cache/canon-hash emit/compute-admit prover/ast-cex prover/ast-sum-axioms passes/trap-stmt ctir/driver ctir/tv_spirv ctir/tv_ptx; do
    batch_add gate "$work/stage0" mutate "lib/compiler/$heavy_first.coax" --root-only --library
  done
  batch_add gate "$work/stage0" mutate lib/compiler/shader.coax
  batch_add gate "$work/stage0" mutate lib/compiler/metal-shader.coax --root-only
  batch_add gate "$work/stage0" mutate lib/compiler/wgsl.coax
  batch_add gate "$work/stage0" mutate lib/proto/importer.coax
  batch_add gate "$work/stage0" mutate lib/compiler/lexer.coax
  for pass in "${authority_passes[@]}"; do
    case "$pass" in emit/c11-driver|emit/c11-checks|emit/c11-types|emit/c11-body|emit/c11-lower|eval/shrink|cache/canon-hash|emit/compute-admit) continue ;; esac
    batch_add gate "$work/stage0" mutate "lib/compiler/$pass.coax" --root-only --library
  done
  for pv_mod in ast-prep-units vcg ast-state ast-prep ast-ops ast-slice ast-discharge ast-vcg-leaf ast-dag ast-prep-rw ast-cone bitblast cdcl omega egraph cnf; do
    batch_add gate "$work/stage0" mutate "lib/compiler/prover/$pv_mod.coax" --root-only --library
  done
  for tpass in trap-elide trap-expr trap-var trap-domain trap-callee trap-scc; do
    batch_add gate "$work/stage0" mutate "lib/compiler/passes/$tpass.coax" --root-only --library
  done
  batch_add gate "$work/stage0" mutate lib/compiler/parser.coax
  batch_add gate "$work/stage0" mutate lib/compiler/sources.coax
  for ctir_base in ir semantics lower "${ctir_mods[@]}"; do
    [[ "$ctir_base" == driver ]] && continue
    batch_add gate "$work/stage0" mutate "lib/compiler/ctir/$ctir_base.coax" --root-only --library
  done
  batch_add gate "$work/stage0" mutate lib/compiler/transaction-runtime.coax --library --root-only
  batch_add gate "$work/stage0" mutate lib/compiler/budget.coax
  batch_add gate "$work/stage0" mutate lib/compiler/check-domains.coax --root-only
  batch_add gate "$work/stage0" mutate lib/compiler/profiles.coax
  batch_add gate "$work/stage0" mutate lib/compiler/provenance.coax
  batch_add gate "$work/stage0" mutate lib/compiler/mutation-schedule.coax
  batch_add gate "$work/stage0" mutate lib/compiler/compute.coax
  batch_add gate "$work/stage0" mutate lib/compiler/effects.coax --root-only
  batch_add gate "$work/stage0" mutate lib/compiler/syscalls.coax --root-only
  batch_add gate "$work/stage0" mutate lib/compiler/script-profile.coax --root-only
  batch_add gate "$work/stage0" mutate lib/compiler/quantity.coax --root-only
  batch_add gate "$work/stage0" mutate lib/compiler/native-checks.coax
  batch_add gate "$work/stage0" mutate lib/compiler/native-execution.coax --root-only
  batch_add gate "$work/stage0" mutate lib/compiler/quantified-execution.coax --root-only
  batch_add gate "$work/stage0" mutate lib/compiler/native-semantics.coax --root-only
  batch_add gate "$work/stage0" mutate lib/compiler/spirv.coax
  batch_add gate "$work/stage0" mutate lib/proto/wire.coax
  batch_add gate "$work/stage0" mutate lib/crypto/sha256-kernel.coax
  batch_add gate "$work/stage0" mutate lib/proto/fingerprint.coax
  batch_wait
  batch_max="$saved_bmax"
fi
unset COAX_MUTATION_FULL

warm_roots=(
  emit/c11-driver prover/ast-driver ctir/driver eval/probe
  cache/records driver/pipeline driver/reports driver/source-compose
  driver/check-reuse driver/skeleton driver/manifest
)
for warm_mod in "${warm_roots[@]}"; do
  [[ -f "lib/compiler/$warm_mod.coax" ]] || continue
  batch_add "$work/stage0" test "lib/compiler/$warm_mod.coax" --library --release
done
batch_wait

COAX_SERVE=0 COAX_CHECK_JOBS=4 "$work/stage0" c --jobs 8 lib/compiler/coax-driver.coax --library --release "${driver_split_args[@]}" --header "$work/stage2/coax-driver.h" > "$work/stage2/coax-driver.c"

# Verify checked-in pure-C11 driver seed matches Stage 0's output.
if grep -q '^/\* coax-unit ' bootstrap/coax-driver.c; then
  if ! cmp -s bootstrap/coax-driver.c "$work/stage2/coax-driver.c" || ! cmp -s bootstrap/coax-driver.h "$work/stage2/coax-driver.h"; then
    echo "Driver seed bootstrap/coax-driver.{c,h} is stale. Regenerate with (cd coax && ./bin/coax c lib/compiler/coax-driver.coax --library --release ${driver_split_args[*]} --header bootstrap/coax-driver.h > bootstrap/coax-driver.c)" >&2
    exit 1
  fi
else
  "$work/stage0" c lib/compiler/coax-driver.coax --library --release --header "$work/unsplit-coax-driver.h" > "$work/unsplit-coax-driver.c"
  if ! cmp -s bootstrap/coax-driver.c "$work/unsplit-coax-driver.c" || ! cmp -s bootstrap/coax-driver.h "$work/unsplit-coax-driver.h"; then
    echo "Driver seed bootstrap/coax-driver.{c,h} is stale. Regenerate coax/bootstrap/coax-driver.{c,h} using a trusted compiler." >&2
    exit 1
  fi
fi

# Stage 2 -> Stage 3 pure-C11 fixed-point build & byte-for-byte verification (#34, R25).
"${CC:-cc}" "${c_flags[@]}" -O2 -DCOAX_PURE_C11_DRIVER -DCOAX_HAS_PROTO_RUNTIME "-fdebug-prefix-map=$PWD=coax-stage" -I "$work/stage2" -I "$work" -I src -c src/host_shim.c -o "$work/final_shim.o" &
pid_fshim=$!
(
  cd "$work/stage2"
  compile_split_c coax-driver.c . driver -O2 "-fdebug-prefix-map=$PWD=coax-stage"
) &
pid_s2_cc=$!
wait "$pid_fshim"
wait "$pid_s2_cc"
s2_objs=()
for obj in "$work/stage2"/driver*.o; do s2_objs+=("$(basename "$obj")"); done
( cd "$work/stage2" && "${CC:-cc}" "${c_flags[@]}" -O2 -Wl,-S -o coax ../final_shim.o "${s2_objs[@]}" "${sys_libs[@]}" ${link_flags[@]+"${link_flags[@]}"} )

for warm_mod in checker eval/exec "${warm_roots[@]}"; do
  [[ -f "lib/compiler/$warm_mod.coax" ]] || continue
  batch_add "$work/stage2/coax" test "lib/compiler/$warm_mod.coax" --library --release
done
batch_wait

COAX_SERVE=0 COAX_CHECK_JOBS=4 "$work/stage2/coax" c --jobs 8 lib/compiler/coax-driver.coax --library --release "${driver_split_args[@]}" --header "$work/stage3/coax-driver.h" > "$work/stage3/coax-driver.c"
cmp -s "$work/stage2/coax-driver.c" "$work/stage3/coax-driver.c" || { echo 'coax bootstrap: Stage 2 vs Stage 3 emitted C diverged' >&2; exit 1; }
cmp -s "$work/stage2/coax-driver.h" "$work/stage3/coax-driver.h" || { echo 'coax bootstrap: Stage 2 vs Stage 3 emitted header diverged' >&2; exit 1; }

"${CC:-cc}" "${c_flags[@]}" -I "$work" "$work/provenance.c" provenance-bridge.c -lm -o "$work/provenance-check" ${link_flags[@]+"${link_flags[@]}"} &
pid_prov_cc=$!
(
  cd "$work/stage3"
  compile_split_c coax-driver.c . driver -O2 "-fdebug-prefix-map=$PWD=coax-stage"
)
for obj in "${s2_objs[@]}"; do
  cmp -s "$work/stage2/$obj" "$work/stage3/$obj" || { echo "coax bootstrap: Stage 2 vs Stage 3 object $obj diverged" >&2; exit 1; }
done
( cd "$work/stage3" && "${CC:-cc}" "${c_flags[@]}" -O2 -Wl,-S -o coax ../final_shim.o "${s2_objs[@]}" "${sys_libs[@]}" ${link_flags[@]+"${link_flags[@]}"} )
if [[ "$(uname -s)" == Darwin ]]; then
  ( cd "$work/stage2" && strip -o coax.stripped coax )
  ( cd "$work/stage3" && strip -o coax.stripped coax )
else
  ( cd "$work/stage2" && strip --strip-all -o coax.stripped coax )
  ( cd "$work/stage3" && strip --strip-all -o coax.stripped coax )
fi
cmp -s "$work/stage2/coax.stripped" "$work/stage3/coax.stripped" || { echo 'coax bootstrap: Stage 2 vs Stage 3 stripped binary diverged' >&2; exit 1; }
cp "$work/stage3/coax" "$work/coax"

# Final Stage 3 provenance reproduction gate (Stage 0 == Stage 2 == Stage 3 already verified above).
emit_provenance "$work/coax" "$work/final-provenance.h" "$work/final-provenance.c"
cmp "$work/provenance.c" "$work/final-provenance.c"
cmp "$work/provenance.h" "$work/final-provenance.h"
wait "$pid_prov_cc"

COAX_RELEASE_COMPILER="$PWD/$work/coax" ../scripts/coax-release.sh --check --binary "$PWD/$work/coax"

# Publish only a fully checked build. C11/header artifacts remain available for native tests.
cp "$work/lexer.c" bin/lexer.c
cp "$work/lexer.h" bin/lexer.h
cp "$work/profiles.c" bin/profiles.c
cp "$work/profiles.h" bin/profiles.h
cp "$work/check-domains.c" bin/check-domains.c
cp "$work/check-domains.h" bin/check-domains.h
cp "$work/parser.c" bin/parser.c
cp "$work/parser.h" bin/parser.h
cp "$work/checker.c" bin/checker.c
cp "$work/checker.h" bin/checker.h
cp "$work/sources.c" bin/sources.c
cp "$work/sources.h" bin/sources.h
cp "$work/proto_runtime.inc" bin/proto_runtime.inc
cp "$work/proto_importer.c" bin/proto_importer.c
cp "$work/proto_importer.h" bin/proto_importer.h
cp "$work/stage2/coax-driver.c" bin/coax-driver.c
cp "$work/stage2/coax-driver.h" bin/coax-driver.h
cp "$work/mutation-survivors" bin/mutation-survivors
# A record is published only after all three bootstrap stages and mandatory
# compiler gates pass, and only if the exact inputs stayed unchanged.
[[ "$(./provenance.sh fingerprint "$root")" == "$input_identity" ]] || { echo 'compiler inputs changed during bootstrap' >&2; exit 1; }
./provenance.sh write "$root" "$work/coax" "$work/provenance-check" "$work/provenance.record" "$input_identity"
./provenance.sh verify "$root" "$work/coax" "$work/provenance-check" "$work/provenance.record"
mv "$work/coax" bin/coax
mv "$work/provenance-check" bin/provenance-check
mv "$work/provenance.record" bin/provenance.record
rm -rf "$work"
trap - EXIT
