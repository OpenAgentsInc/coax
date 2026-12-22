#!/usr/bin/env bash
# Firm reason: 4 (bootstrap seed: compares the C11 seeds with what a host C11 compiler's stage0 emits)
# Check that the C11 bootstrap seeds (bootstrap/*.c, *.h, *.inc) are what stage0
# emits on this host and under Linux GCC, the compiler the API image builds
# with (coax/web/api/Dockerfile), with zero C++ toolchain installed.
#
#   coax/seed-portability.sh           this host only
#   coax/seed-portability.sh --linux   also debian:bookworm-slim GCC (C11 only),
#                                      through Docker when it runs, else Cloud Build
#
# Run it after refreshing a seed or changing coax/lib/compiler/emit/. It runs no
# mutation gates; coax/build.sh still decides whether a seed is trusted.
set -euo pipefail
export LC_ALL=C COAX_SERVE=0
here="$(cd "$(dirname "$0")" && pwd -P)"
repo="$(cd "$here/.." && pwd -P)"
seeds=(strict-math transaction-runtime budget check-domains profiles mutation-schedule lexer sources parser checker)

emit_c_char_array() {
  printf 'static const char %s[] = {\n' "$1"; shift
  od -An -tu1 -v "$@" | awk '{ for (i = 1; i <= NF; i++) printf "%s,", ($i > 127 ? "(char)" $i : $i); if (NF) printf "\n" } END { printf "0};\n" }'
}

compile_c_unit() {
  local src="$1" out_dir="$2" base="$3" opt="$4"
  mkdir -p "$out_dir/parts"
  local ids pids=() id
  ids="$(awk -v dir="$out_dir/parts" -v base="$base" '
    /^\/\* coax-unit [A-Za-z0-9]+ \*\/$/ { if (f) close(f); f = dir "/" base ".u" $3 ".c"; print "#include \"" base ".prelude.h\"" > f; print $3; next }
    { if (f) print > f; else print > (dir "/" base ".prelude.h") }' "$src")"
  unit_objs=()
  if [[ -z "$ids" ]]; then
    "${CC:-cc}" -std=c11 "$opt" -w -ffp-contract=off -c "$src" -o "$out_dir/$base.o"
    unit_objs+=("$out_dir/$base.o")
  else
    for id in $ids; do
      "${CC:-cc}" -std=c11 "$opt" -w -ffp-contract=off -I "$out_dir/parts" -c "$out_dir/parts/$base.u$id.c" -o "$out_dir/$base.u$id.o" &
      pids+=("$!")
      unit_objs+=("$out_dir/$base.u$id.o")
    done
    for id in "${pids[@]}"; do wait "$id"; done
  fi
}

compare() {  # compare ROOT: build stage0 from ROOT's pure-C11 seed, emit, compare
  cd "$1/coax"
  local w rc=0 s sys_libs=(-lm -pthread)
  [[ "$(uname -s)" == Darwin ]] && sys_libs=(-lm)
  w="$(mktemp -d)"
  {
    emit_c_char_array PROTO_CORE_SOURCE lib/proto/wire.coax
    emit_c_char_array PROTO_MEMORY_SOURCE lib/proto/memory.coax
    emit_c_char_array PROTO_IMPORTER_SOURCE lib/proto/importer.coax
    emit_c_char_array PROTO_FINGERPRINT_SOURCE lib/crypto/sha256-kernel.coax lib/proto/fingerprint.coax
  } > "$w/proto_runtime.inc" &
  local pid_inc=$!
  "${CC:-cc}" -std=c11 -O2 -DCOAX_PURE_C11_DRIVER -I bootstrap -I src -c src/host_shim.c -o "$w/stage0-shim.o" &
  local pid_shim=$!
  compile_c_unit bootstrap/coax-driver.c "$w/s0" driver -O1
  wait "$pid_shim" "$pid_inc"
  "${CC:-cc}" -std=c11 -O1 -o "$w/stage0" "$w/stage0-shim.o" "${unit_objs[@]}" "${sys_libs[@]}"

  local pids=()
  for s in "${seeds[@]}"; do
    "$w/stage0" c "lib/compiler/$s.coax" --library --header "$w/$s.h" > "$w/$s.c" &
    pids+=("$!")
  done
  "$w/stage0" c lib/compiler/eval/exec.coax --library --header "$w/eval-pass.h" > "$w/eval-pass.c" &
  pids+=("$!")
  for s in "${pids[@]}"; do wait "$s"; done

  for s in "${seeds[@]}" eval-pass; do
    if cmp -s "bootstrap/$s.c" "$w/$s.c" && cmp -s "bootstrap/$s.h" "$w/$s.h"; then echo "$s: matches"
    else echo "$s: DIFFERS from what stage0 emits"; diff "bootstrap/$s.c" "$w/$s.c" | head -20 || true; rc=1; fi
  done
  for s in strict-math transaction-runtime; do
    awk '{ gsub(/\\/, "\\\\"); gsub(/"/, "\\\""); printf "\"%s\\n\"\n", $0 }' "$w/$s.c" > "$w/$s.inc"
    if ! cmp -s "bootstrap/$s.inc" "$w/$s.inc"; then
      echo "$s.inc: DIFFERS from what stage0 emits"; diff "bootstrap/$s.inc" "$w/$s.inc" | head -20 || true; rc=1
    fi
  done

  # Warm modular #authority check-cache entries under --release before whole-driver emission.
  local warm_pids=()
  for mod in skeleton manifest reports source-compose check-reuse pipeline; do
    [[ -f "lib/compiler/driver/$mod.coax" ]] || continue
    "$w/stage0" test "lib/compiler/driver/$mod.coax" --library --release > /dev/null &
    warm_pids+=("$!")
  done
  for s in "${warm_pids[@]}"; do wait "$s"; done

  local split_args=()
  if grep -q '^/\* coax-unit ' bootstrap/coax-driver.c; then
    split_args=(--split "$(sed -n '1s/.*(coax c --split \([0-9][0-9]*\)).*/\1/p' bootstrap/coax-driver.c)")
    [[ -n "${split_args[1]:-}" ]] || split_args=(--split 16)
  fi
  "$w/stage0" c lib/compiler/coax-driver.coax --library --release ${split_args[@]+"${split_args[@]}"} --header "$w/coax-driver.h" > "$w/coax-driver.c"
  if cmp -s bootstrap/coax-driver.c "$w/coax-driver.c" && cmp -s bootstrap/coax-driver.h "$w/coax-driver.h"; then echo "coax-driver: matches"
  else echo "coax-driver: DIFFERS from what stage0 emits"; diff bootstrap/coax-driver.c "$w/coax-driver.c" | head -20 || true; rc=1; fi

  "${CC:-cc}" -std=c11 -O2 -DCOAX_PURE_C11_DRIVER -DCOAX_HAS_PROTO_RUNTIME -I "$w" -I src -c src/host_shim.c -o "$w/final-shim.o" &
  pid_shim=$!
  compile_c_unit "$w/coax-driver.c" "$w/s2" final -O1
  wait "$pid_shim"
  "${CC:-cc}" -std=c11 -O1 -o "$w/final" "$w/final-shim.o" "${unit_objs[@]}" "${sys_libs[@]}"
  COAX_TEST_COMPILER="$w/final" python3 tests/strict_math.py || rc=1
  rm -rf "$w"
  return $rc
}
case "${1:-}" in
  --inside) compare "$2"; exit ;;
  '') compare "$repo"; exit ;;
  --linux) ;;
  *) echo 'usage: seed-portability.sh [--linux]' >&2; exit 2 ;;
esac
echo "host ($("${CC:-cc}" --version | head -1)):"
compare "$repo"
ctx="$(mktemp -d)"
trap 'rm -rf "$ctx"' EXIT
git -C "$repo" ls-files -z -- coax/src coax/bootstrap coax/lib ':(glob)coax/*' | (cd "$repo" && rsync -a --from0 --files-from=- ./ "$ctx/")
mkdir -p "$ctx/coax/tests"
cp "$here/tests/strict_math.py" "$here/tests/strict-math.coax" "$ctx/coax/tests/"
cp "$here/seed-portability.sh" "$ctx/coax/"
# The working tree's copies, so an uncommitted refresh is what gets checked.
# Deliberately installs gcc only (zero C++ toolchain on Linux).
cmd='apt-get update -qq && apt-get install -y -qq --no-install-recommends gcc libc6-dev python3 > /dev/null && coax/seed-portability.sh --inside'
echo 'linux (debian:bookworm-slim GCC, zero C++):'
if docker info > /dev/null 2>&1; then
  docker run --rm -v "$ctx:/w" -w /w debian:bookworm-slim bash -c "$cmd /w"
else
  project=openagentsgemini region=us-central1
  printf 'steps:\n- name: debian:bookworm-slim\n  entrypoint: bash\n  args: [-c, "%s /workspace"]\noptions:\n  machineType: E2_HIGHCPU_32\n' "$cmd" > "$ctx/cloudbuild.yaml"
  out="$(CLOUDSDK_CONFIG="${CLOUDSDK_CONFIG:-$HOME/work/.secrets/gcloud-sa-config}" gcloud builds submit "$ctx" --project "$project" --region "$region" \
    --config "$ctx/cloudbuild.yaml" --service-account "projects/$project/serviceAccounts/oa-mvp-automation@$project.iam.gserviceaccount.com" \
    --default-buckets-behavior REGIONAL_USER_OWNED_BUCKET 2>&1)" && rc=0 || rc=$?
  if [[ $rc != 0 ]]; then printf '%s\n' "$out" >&2
  else grep -E '^(lexer|sources|parser|checker|strict-math|transaction-runtime|budget|check-domains|profiles|mutation-schedule|eval-pass|coax-driver): |^fixed math: |^[<>] ' <<< "$out" || true; fi
  exit $rc
fi
