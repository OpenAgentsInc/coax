#!/usr/bin/env bash
# Coax owns metadata/validation/rendering. This adapter compiles it, transports
# its fixed output bundle and compares/writes files. No Python build dependency.
set -euo pipefail
export LC_ALL=C
root="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$root"
mode=${1:---check}; [[ $mode == --check || $mode == --write ]] || { echo 'usage: scripts/coax-release.sh --check|--write [--binary FILE]' >&2; exit 2; }
shift || true
binary=""
if [[ $# != 0 ]]; then [[ $# == 2 && $1 == --binary ]] || exit 2; binary=$2; fi
work=$(mktemp -d "${TMPDIR:-/tmp}/coax-release.XXXXXX")
trap 'rc=$?; find "$work" -depth -delete; exit "$rc"' EXIT
sha() {
  if command -v shasum >/dev/null 2>&1; then shasum -a 256 | awk '{print $1}'
  else sha256sum | awk '{print $1}'; fi
}
compiler=${COAX_RELEASE_COMPILER:-$root/coax/bin/coax}
# This executable runs during Xcode builds too. The generated catalogue is a
# host tool, never an iPhone/Simulator binary, even under an inherited SDKROOT.
host_flags=()
sys_libs=(-lm -pthread)
if [[ $(uname -s) == Darwin ]]; then
  export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
  unset IPHONEOS_DEPLOYMENT_TARGET
  host_flags=(-target "${COAX_HOST_TARGET:-$(uname -m)-apple-macosx11.0}")
  sys_libs=(-lm)
elif [[ -n ${COAX_HOST_TARGET:-} ]]; then host_flags=(-target "$COAX_HOST_TARGET"); fi
if [[ ! -x $compiler ]]; then
  # Bootstrap only a temporary pure-C11 generator frontend, never publish an
  # unchecked compiler. The checked-in header is the release seed for stage0.
  mkdir -p "$work/seed/parts"
  ids="$(awk -v dir="$work/seed/parts" -v base="driver" '
    /^\/\* coax-unit [A-Za-z0-9]+ \*\/$/ { if (f) close(f); f = dir "/" base ".u" $3 ".c"; print "#include \"" base ".prelude.h\"" > f; print $3; next }
    { if (f) print > f; else print > (dir "/" base ".prelude.h") }' "coax/bootstrap/coax-driver.c")"
  seed_objs=()
  seed_pids=()
  if [[ -z "$ids" ]]; then
    "${CC:-cc}" -std=c11 -O1 -w -ffp-contract=off "${host_flags[@]}" -c "coax/bootstrap/coax-driver.c" -o "$work/seed/coax-driver.o" &
    seed_pids+=("$!")
    seed_objs+=("$work/seed/coax-driver.o")
  else
    for id in $ids; do
      "${CC:-cc}" -std=c11 -O1 -w -ffp-contract=off "${host_flags[@]}" -I "$work/seed/parts" -c "$work/seed/parts/driver.u$id.c" -o "$work/seed/driver.u$id.o" &
      seed_pids+=("$!")
      seed_objs+=("$work/seed/driver.u$id.o")
    done
  fi
  "${CC:-cc}" -std=c11 -O1 "${host_flags[@]}" -DCOAX_PURE_C11_DRIVER -I coax/bootstrap -I coax/src -c "coax/src/host_shim.c" -o "$work/seed/host_shim.o" &
  seed_pids+=("$!")
  for pid in "${seed_pids[@]}"; do wait "$pid"; done
  "${CC:-cc}" -std=c11 -O1 "${host_flags[@]}" "$work/seed/host_shim.o" "${seed_objs[@]}" "${sys_libs[@]}" -o "$work/stage0"
  compiler=$work/stage0
fi

# Cache the compiled catalogue and changelog C11 binaries by exact SHA-256 of
# the compiler, their Coax/C sources, and target flags; both still run fresh
# against the working tree's markdown and Git history on every invocation.
tool_cache="${COAX_RELEASE_TOOL_CACHE:-${HOME:-/tmp}/.cache/coax-release-tools}"
mkdir -p "$tool_cache" 2>/dev/null || tool_cache=""
compiler_ver="$("$compiler" version 2>/dev/null || true)"
tool_key=""
if [[ -n "$tool_cache" ]]; then
  tool_key="$({
    printf 'coax-release-tools-v1\0%s\0%s\0%s\0' "$(sha < "$compiler")" "$compiler_ver" "${host_flags[*]}"
    printf '%s\0' "$("${CC:-cc}" --version)"
    for f in coax/release.coax coax/release-model.coax coax/changelog.coax coax/changelog-model.coax coax/changelog-bridge.c; do
      printf '%s\0%s\0' "$f" "$(sha < "$root/$f")"
    done
  } | sha)"
fi
cat_bin="$work/catalogue"
chg_bin="$work/changelog"
if [[ -n "$tool_key" && -x "$tool_cache/$tool_key.catalogue" && -x "$tool_cache/$tool_key.changelog" ]]; then
  cat_bin="$tool_cache/$tool_key.catalogue"
  chg_bin="$tool_cache/$tool_key.changelog"
else
  (
    COAX_SERVE=0 "$compiler" c "$root/coax/release.coax" > "$work/catalogue.c"
    "${CC:-cc}" -std=c11 -O1 -w -ffp-contract=off "${host_flags[@]}" "$work/catalogue.c" -lm -o "$work/catalogue"
  ) &
  pid_cat=$!
  (
    COAX_SERVE=0 "$compiler" c "$root/coax/changelog.coax" --library --header "$work/changelog.h" > "$work/changelog.c"
    "${CC:-cc}" -std=c11 -O1 -w -ffp-contract=off "${host_flags[@]}" -I "$work" "$work/changelog.c" "$root/coax/changelog-bridge.c" -lm -o "$work/changelog"
  ) &
  pid_chg=$!
  wait "$pid_cat"
  wait "$pid_chg"
  if [[ -n "$tool_key" ]]; then
    cp "$work/catalogue" "$tool_cache/.$tool_key.cat.$$" 2>/dev/null && mv "$tool_cache/.$tool_key.cat.$$" "$tool_cache/$tool_key.catalogue" 2>/dev/null || true
    cp "$work/changelog" "$tool_cache/.$tool_key.chg.$$" 2>/dev/null && mv "$tool_cache/.$tool_key.chg.$$" "$tool_cache/$tool_key.changelog" 2>/dev/null || true
  fi
fi

"$cat_bin" > "$work/bundle"
mkdir -p "$work/outputs"
awk -v dest="$work/outputs" '
BEGIN {
 allowed["coax/src/release.h"]=1;allowed["coax/release-status.json"]=1;
 allowed["coax/STATUS.md"]=1;allowed["books/coax/appendix-a-keywords.md"]=1;
 allowed["coax/generated/current.md"]=1;allowed["coax/generated/version-example.md"]=1;
}
/^@@coax-file / {
 if (active || !($2 in allowed) || seen[$2]++) exit 10;
 path=$2;gsub("/","_",path);file=dest "/" path;active=1;next;
}
/^@@coax-end$/ {if(!active)exit 11;close(file);active=0;next;}
{if(!active)exit 12;print $0 > file;}
END {if(active)exit 13;for(path in allowed)if(!(path in seen))exit 14;}
' "$work/bundle"
files=(coax/src/release.h coax/release-status.json coax/STATUS.md books/coax/appendix-a-keywords.md coax/generated/current.md coax/generated/version-example.md)
failed=0
# Version banners are bounded regions; unrelated prose and historical versions
# are never searched/replaced by value.
managed=(coax/README.md coax/spec.md coax/ROADMAP.md books/coax/ch01-getting-started.md books/coax/ch06-memory.md books/coax/ch27-inside-coax0.md books/coax/ch28-road-ahead.md books/coax/ch10-organizing-programs.md books/coax/appendix-b-error-codes.md)
for path in "${managed[@]}"; do
  awk -v fragment="$work/outputs/coax_generated_current.md" '
  /^<!-- coax-release:current:start -->$/ {print;while((getline line < fragment)>0)print line;close(fragment);active=1;seen++;next;}
  /^<!-- coax-release:current:end -->$/ {if(!active)exit 20;active=0;print;next;}
  !active {print;}
  END {if(active || seen!=1)exit 21;}
  ' "$path" > "$work/outputs/${path//\//_}"
done
path=books/coax/ch01-getting-started.md
awk -v fragment="$work/outputs/coax_generated_version-example.md" '
/^<!-- coax-release:version-example:start -->$/ {print;while((getline line < fragment)>0)print line;close(fragment);active=1;seen++;next;}
/^<!-- coax-release:version-example:end -->$/ {if(!active)exit 22;active=0;print;next;}
!active {print;}
END {if(active || seen!=1)exit 23;}
' "$work/outputs/${path//\//_}" > "$work/managed"
mv "$work/managed" "$work/outputs/${path//\//_}"
# Changelog structure and commit-line rendering are checked Coax. Git supplies
# the observed introducing commit; archives retain structure checks without Git.
version=$(awk -F '"' '/COAX_RELEASE_VERSION\[\]/{sub(/^coax0 /,"",$2);print $2}' "$work/outputs/coax_src_release.h")
release_commit=""
if [[ $(git rev-parse --show-toplevel 2>/dev/null || true) == "$root" ]]; then
  release_commit=pending
  candidate=$(git log --first-parent --reverse --format=%H -S "IMPLEMENTATION_VERSION :: \"$version\";" -- coax/release.coax | head -1)
  if [[ -n $candidate ]]; then
    observed=$(git show "$candidate:coax/release.coax" | awk -F '"' '/^IMPLEMENTATION_VERSION :: /{print $2}')
    [[ $observed != "$version" ]] || release_commit=$candidate
  fi
fi
"$chg_bin" "$root/coax/CHANGELOG.md" "$version" "$release_commit" "$mode" > "$work/outputs/coax_CHANGELOG.md"
files+=(coax/CHANGELOG.md)
if [[ -n $binary ]]; then
  "$binary" status --json > "$work/binary.json"
  "$binary" version > "$work/version"
  "$binary" status > "$work/binary.md" 2> /dev/null  # the build-worker budget goes to stderr
  if ! cmp -s "$work/binary.json" "$work/outputs/coax_release-status.json" || ! cmp -s "$work/binary.md" "$work/outputs/coax_STATUS.md"; then echo 'release/status drift: compiler binary metadata' >&2; failed=1; fi
  awk -F '"' '/COAX_RELEASE_VERSION\[\]/{print $2}' "$work/outputs/coax_src_release.h" > "$work/expected-version"
  if ! cmp -s "$work/version" "$work/expected-version"; then echo 'release/status drift: compiler version' >&2; failed=1; fi
fi
# Preflight every region and optional binary before writing any snapshots.
[[ $failed == 0 ]] || exit 1
for path in "${files[@]}" "${managed[@]}"; do
  source_file="$work/outputs/${path//\//_}"
  if [[ $mode == --write ]]; then mkdir -p "$(dirname "$path")"; cp "$source_file" "$path";
  elif ! cmp -s "$path" "$source_file"; then echo "release/status drift: $path (run scripts/coax-release.sh --write)" >&2; failed=1; fi
done
[[ $failed == 0 ]]
