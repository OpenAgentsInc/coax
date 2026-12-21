#!/usr/bin/env bash
# Firm reason: 4 (bootstrap seed: compares the C seeds with what a host C++ compiler's stage0 emits)
# Check that the frontend C seeds (bootstrap/*.c and .h) are what stage0
# emits on this host and under Linux GCC, the compiler the API image builds
# with (coax/web/api/Dockerfile). Clang and GCC evaluate the operands of an
# unsequenced C++ expression in different orders, so an emitter that numbers
# temporaries inside one is platform dependent; a seed refreshed on a Mac then
# fails the Linux bootstrap with "Checker seed is stale".
#
#   coax/seed-portability.sh           this host only
#   coax/seed-portability.sh --linux   also debian:bookworm-slim GCC, through
#                                      Docker when it runs, else Cloud Build
#
# Run it after refreshing a seed or changing coax/src/emit_c.cpp. It runs no
# gates; coax/build.sh still decides whether a seed is trusted.
set -euo pipefail
export LC_ALL=C
here="$(cd "$(dirname "$0")" && pwd -P)"
repo="$(cd "$here/.." && pwd -P)"
seeds=(lexer sources parser checker strict-math)
compare() {  # compare ROOT: build stage0 from ROOT's seeds, emit, compare
  cd "$1/coax"
  local w rc=0 s
  w="$(mktemp -d)"
  {
    printf 'static constexpr char PROTO_CORE_SOURCE[] = R"COAX_CORE('; cat lib/proto/wire.coax
    printf ')COAX_CORE";\nstatic constexpr char PROTO_MEMORY_SOURCE[] = R"COAX_MEMORY('; cat lib/proto/memory.coax
    printf ')COAX_MEMORY";\nstatic constexpr char PROTO_IMPORTER_SOURCE[] = R"COAX_IMPORTER('; cat lib/proto/importer.coax
    printf ')COAX_IMPORTER";\nstatic constexpr char PROTO_FINGERPRINT_SOURCE[] = R"COAX_FP('; cat lib/crypto/sha256-kernel.coax lib/proto/fingerprint.coax
    printf ')COAX_FP";\n'
  } > "$w/proto_runtime.inc"
  local objs=()
  for s in budget check-domains profiles mutation-schedule lexer parser checker sources errors-pass verify-pass jobs-pass trap-elide cli-args-pass diagnostics-pass emit-c-pass eval-pass manifest-pass; do
    "${CC:-cc}" -std=c11 -O1 -c "bootstrap/$s.c" -o "$w/seed-$s.o" & objs+=("$w/seed-$s.o")
  done
  "${CC:-cc}" -std=c11 -O2 -c src/host_shim.c -o "$w/host_shim.o" &
  wait
  "${CXX:-c++}" -std=c++20 -O1 -w -DCOAX_BOOTSTRAP_IMPORTER -I bootstrap -I "$w" -o "$w/stage0" src/main.cpp "$w/host_shim.o" "${objs[@]}"
  for s in "${seeds[@]}"; do
    "$w/stage0" c "lib/compiler/$s.coax" --library --header "$w/$s.h" > "$w/$s.c"
    if cmp -s "bootstrap/$s.c" "$w/$s.c" && cmp -s "bootstrap/$s.h" "$w/$s.h"; then echo "$s: matches"
    else echo "$s: DIFFERS from what stage0 emits"; diff "bootstrap/$s.c" "$w/$s.c" | head -20 || true; rc=1; fi
  done
  "$w/stage0" c lib/compiler/driver/errors.coax --library --header "$w/errors-pass.h" > "$w/errors-pass.c"
  if cmp -s bootstrap/errors-pass.c "$w/errors-pass.c" && cmp -s bootstrap/errors-pass.h "$w/errors-pass.h"; then echo "errors-pass: matches"
  else echo "errors-pass: DIFFERS from what stage0 emits"; diff bootstrap/errors-pass.c "$w/errors-pass.c" | head -20 || true; rc=1; fi
  "$w/stage0" c lib/compiler/verify/runner.coax --library --header "$w/verify-pass.h" > "$w/verify-pass.c"
  if cmp -s bootstrap/verify-pass.c "$w/verify-pass.c" && cmp -s bootstrap/verify-pass.h "$w/verify-pass.h"; then echo "verify-pass: matches"
  else echo "verify-pass: DIFFERS from what stage0 emits"; diff bootstrap/verify-pass.c "$w/verify-pass.c" | head -20 || true; rc=1; fi
  "$w/stage0" c lib/compiler/driver/jobs.coax --library --header "$w/jobs-pass.h" > "$w/jobs-pass.c"
  if cmp -s bootstrap/jobs-pass.c "$w/jobs-pass.c" && cmp -s bootstrap/jobs-pass.h "$w/jobs-pass.h"; then echo "jobs-pass: matches"
  else echo "jobs-pass: DIFFERS from what stage0 emits"; diff bootstrap/jobs-pass.c "$w/jobs-pass.c" | head -20 || true; rc=1; fi
  "$w/stage0" c lib/compiler/passes/trap-elide.coax --library --header "$w/trap-elide.h" > "$w/trap-elide.c"
  if cmp -s bootstrap/trap-elide.c "$w/trap-elide.c" && cmp -s bootstrap/trap-elide.h "$w/trap-elide.h"; then echo "trap-elide: matches"
  else echo "trap-elide: DIFFERS from what stage0 emits"; diff bootstrap/trap-elide.c "$w/trap-elide.c" | head -20 || true; rc=1; fi
  "$w/stage0" c lib/compiler/driver/cli-args.coax --library --header "$w/cli-args-pass.h" > "$w/cli-args-pass.c"
  if cmp -s bootstrap/cli-args-pass.c "$w/cli-args-pass.c" && cmp -s bootstrap/cli-args-pass.h "$w/cli-args-pass.h"; then echo "cli-args-pass: matches"
  else echo "cli-args-pass: DIFFERS from what stage0 emits"; diff bootstrap/cli-args-pass.c "$w/cli-args-pass.c" | head -20 || true; rc=1; fi
  "$w/stage0" c lib/compiler/driver/diagnostics.coax --library --header "$w/diagnostics-pass.h" > "$w/diagnostics-pass.c"
  if cmp -s bootstrap/diagnostics-pass.c "$w/diagnostics-pass.c" && cmp -s bootstrap/diagnostics-pass.h "$w/diagnostics-pass.h"; then echo "diagnostics-pass: matches"
  else echo "diagnostics-pass: DIFFERS from what stage0 emits"; diff bootstrap/diagnostics-pass.c "$w/diagnostics-pass.c" | head -20 || true; rc=1; fi
  "$w/stage0" c lib/compiler/emit/c11-driver.coax --library --header "$w/emit-c-pass.h" > "$w/emit-c-pass.c"
  if cmp -s bootstrap/emit-c-pass.c "$w/emit-c-pass.c" && cmp -s bootstrap/emit-c-pass.h "$w/emit-c-pass.h"; then echo "emit-c-pass: matches"
  else echo "emit-c-pass: DIFFERS from what stage0 emits"; diff bootstrap/emit-c-pass.c "$w/emit-c-pass.c" | head -20 || true; rc=1; fi
  "$w/stage0" c lib/compiler/eval/exec.coax --library --header "$w/eval-pass.h" > "$w/eval-pass.c"
  if cmp -s bootstrap/eval-pass.c "$w/eval-pass.c" && cmp -s bootstrap/eval-pass.h "$w/eval-pass.h"; then echo "eval-pass: matches"
  else echo "eval-pass: DIFFERS from what stage0 emits"; diff bootstrap/eval-pass.c "$w/eval-pass.c" | head -20 || true; rc=1; fi
  "$w/stage0" c lib/compiler/driver/manifest.coax --library --header "$w/manifest-pass.h" > "$w/manifest-pass.c"
  if cmp -s bootstrap/manifest-pass.c "$w/manifest-pass.c" && cmp -s bootstrap/manifest-pass.h "$w/manifest-pass.h"; then echo "manifest-pass: matches"
  else echo "manifest-pass: DIFFERS from what stage0 emits"; diff bootstrap/manifest-pass.c "$w/manifest-pass.c" | head -20 || true; rc=1; fi
  # checks-c needs the native-check kernels in the final compiler. Stage0
  # remains the seed comparator; it deliberately refuses native check output.
  "$w/stage0" c lib/compiler/compiler.coax --library --header "$w/proto_importer.h" > "$w/proto_importer.c"
  "${CC:-cc}" -std=c11 -O1 -c "$w/proto_importer.c" -o "$w/proto_importer.o"
  "${CXX:-c++}" -std=c++20 -O1 -w -I "$w" -o "$w/final" src/main.cpp "$w/proto_importer.o" "$w/host_shim.o"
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
echo "host ($("${CXX:-c++}" --version | head -1)):"
compare "$repo"
ctx="$(mktemp -d)"
trap 'rm -rf "$ctx"' EXIT
git -C "$repo" ls-files -z -- coax/src coax/bootstrap coax/lib ':(glob)coax/*' | (cd "$repo" && rsync -a --from0 --files-from=- ./ "$ctx/")
mkdir -p "$ctx/coax/tests"
cp "$here/tests/strict_math.py" "$here/tests/strict-math.coax" "$ctx/coax/tests/"
cp "$here/seed-portability.sh" "$ctx/coax/"
# The working tree's copies, so an uncommitted refresh is what gets checked.
cmd='apt-get update -qq && apt-get install -y -qq --no-install-recommends gcc g++ libc6-dev python3 > /dev/null && coax/seed-portability.sh --inside'
echo 'linux (debian:bookworm-slim GCC):'
if docker info > /dev/null 2>&1; then
  docker run --rm -v "$ctx:/w" -w /w debian:bookworm-slim bash -c "$cmd /w"
else
  project=openagentsgemini region=us-central1
  printf 'steps:\n- name: debian:bookworm-slim\n  entrypoint: bash\n  args: [-c, "%s /workspace"]\noptions:\n  machineType: E2_HIGHCPU_32\n' "$cmd" > "$ctx/cloudbuild.yaml"
  out="$(CLOUDSDK_CONFIG="${CLOUDSDK_CONFIG:-$HOME/work/.secrets/gcloud-sa-config}" gcloud builds submit "$ctx" --project "$project" --region "$region" \
    --config "$ctx/cloudbuild.yaml" --service-account "projects/$project/serviceAccounts/oa-mvp-automation@$project.iam.gserviceaccount.com" \
    --default-buckets-behavior REGIONAL_USER_OWNED_BUCKET 2>&1)" && rc=0 || rc=$?
  if [[ $rc != 0 ]]; then printf '%s\n' "$out" >&2
  else grep -E '^(lexer|sources|parser|checker|strict-math|emit-c-pass|eval-pass): |^fixed math: |^[<>] ' <<< "$out" || true; fi
  exit $rc
fi
