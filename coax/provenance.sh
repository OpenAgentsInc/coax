#!/usr/bin/env bash
# Consistency record for one checked compiler build. This is not a signature.
set -euo pipefail
export LC_ALL=C
fail() { echo "coax provenance: $*" >&2; exit 1; }
if command -v shasum >/dev/null 2>&1; then sha_cmd=(shasum -a 256)
elif command -v sha256sum >/dev/null 2>&1; then sha_cmd=(sha256sum)
else fail 'SHA-256 tool unavailable'; fi
sha() { "${sha_cmd[@]}" | awk '{print $1}'; }
file_hash() { [[ -f "$1" && ! -L "$1" ]] || fail "not a regular file: $1"; "${sha_cmd[@]}" < "$1" | awk '{print $1}'; }
fixed_inputs=(
  coax/build.sh coax/bootstrap-build.sh coax/bootstrap-mutation-shards.sh
  coax/mutation-gate.sh coax/check-proto-cap.sh coax/provenance.sh
  coax/provenance-bridge.c coax/release.coax coax/release-model.coax
  coax/changelog.coax coax/changelog-model.coax coax/changelog-bridge.c
  coax/lib/crypto/sha256-kernel.coax scripts/coax-release.sh
)
emit_input_digests() {
  local root="$1" listing="$2" links="$3" digests="$4" names="$5" dir path
  for dir in coax coax/lib scripts coax/src coax/bootstrap coax/lib/compiler coax/lib/proto; do
    [[ -d "$root/$dir" && ! -L "$root/$dir" ]] || fail "missing or linked input directory: $dir"
  done
  find "$root/coax/src" "$root/coax/bootstrap" "$root/coax/lib/compiler" "$root/coax/lib/proto" \( -type l -o -name $'*\n*' \) -print -quit > "$links" || fail 'cannot inspect compiler inputs'
  [[ ! -s "$links" ]] || fail 'linked compiler input'
  for path in "${fixed_inputs[@]}"; do
    [[ -f "$root/$path" && ! -L "$root/$path" ]] || fail "not a regular file: $root/$path"
  done
  {
    for path in "${fixed_inputs[@]}"; do printf '%s/%s\0' "$root" "$path"; done
    find "$root/coax/src" "$root/coax/bootstrap" "$root/coax/lib/compiler" "$root/coax/lib/proto" -type f -print0 | sort -z
  } > "$listing" || fail 'cannot inventory compiler inputs'
  xargs -0 "${sha_cmd[@]}" < "$listing" > "$digests" || fail 'cannot hash compiler inputs'
  tr '\0' '\n' < "$listing" > "$names"
  PREFIX="$root/" awk '
    BEGIN { plen = length(ENVIRON["PREFIX"]) }
    NR == FNR { sub(/^[\\]/, "", $1); d[NR] = $1; n_d = NR; next }
    {
      rel = substr($0, plen + 1)
      if (!(FNR in d) || length(d[FNR]) != 64) exit 1
      printf "%s%c%s%c", rel, 0, d[FNR], 0
    }
    END { if (FNR != n_d) exit 1 }
  ' "$digests" "$names" || fail 'cannot format compiler input digests'
}
fingerprint() (
  local root="$1" os cc cc_path cc_version sdk_path sdk_version path listing links digests names
  listing="$(mktemp "${TMPDIR:-/tmp}/coax-inputs.XXXXXXXX")"
  links="$(mktemp "${TMPDIR:-/tmp}/coax-input-links.XXXXXXXX")"
  digests="$(mktemp "${TMPDIR:-/tmp}/coax-input-digests.XXXXXXXX")"
  names="$(mktemp "${TMPDIR:-/tmp}/coax-input-names.XXXXXXXX")"
  trap 'rm -f "$listing" "$links" "$digests" "$names"' EXIT
  root="$(cd "$root" && pwd -P)"
  os="$(uname -s)"
  cc="${CC:-cc}"
  cc_path="$(command -v "$cc")" || fail 'C compiler unavailable'
  cc_version="$("$cc" --version)" || fail 'cannot identify C compiler'
  if [[ "$os" == Darwin ]]; then
    sdk_path="$(xcrun --show-sdk-path)" || fail 'cannot identify default SDK'
    sdk_version="$(xcrun --show-sdk-version)" || fail 'cannot identify default SDK version'
  fi
  {
    printf 'coax-input-v1\0'
    emit_input_digests "$root" "$listing" "$links" "$digests" "$names"
    printf 'os\0%s\0architecture\0%s\0' "$os" "$(uname -m)"
    printf 'cc\0%s\0%s\0' "$cc_path" "$cc_version"
    if [[ "$os" == Darwin ]]; then
      printf 'default-sdk\0%s\0%s\0' "$sdk_path" "$sdk_version"
    fi
    for path in COAX_LDFLAGS COAX_HOST_TARGET SDKROOT MACOSX_DEPLOYMENT_TARGET IPHONEOS_DEPLOYMENT_TARGET DEVELOPER_DIR CPATH C_INCLUDE_PATH LIBRARY_PATH; do
      printf '%s\0%s\0' "$path" "${!path-}"
    done
  } | sha
)
# The compiler's sources alone, and the platform they are built for: what a
# published build is named by (coax/published.sh). The same input files as
# fingerprint(), without the local compiler, SDK or environment, so every
# machine of a platform computes the same name for the same sources.
source_fingerprint() (
  local root="$1" listing links digests names
  listing="$(mktemp "${TMPDIR:-/tmp}/coax-source-inputs.XXXXXXXX")"
  links="$(mktemp "${TMPDIR:-/tmp}/coax-source-links.XXXXXXXX")"
  digests="$(mktemp "${TMPDIR:-/tmp}/coax-source-digests.XXXXXXXX")"
  names="$(mktemp "${TMPDIR:-/tmp}/coax-source-names.XXXXXXXX")"
  trap 'rm -f "$listing" "$links" "$digests" "$names"' EXIT
  root="$(cd "$root" && pwd -P)"
  {
    printf 'coax-source-v1\0'
    emit_input_digests "$root" "$listing" "$links" "$digests" "$names"
    printf 'os\0%s\0architecture\0%s\0' "$(uname -s)" "$(uname -m)"
  } | sha
)
[[ $# -ge 2 ]] || fail 'usage: provenance.sh fingerprint ROOT | source-fingerprint ROOT | write ROOT BINARY HELPER RECORD EXPECTED | verify ROOT BINARY HELPER RECORD | install ROOT BIN_DIR'
mode="$1"; root="$2"
if [[ "$mode" == fingerprint ]]; then [[ $# == 2 ]] || fail 'invalid arguments'; fingerprint "$root"; exit; fi
if [[ "$mode" == source-fingerprint ]]; then [[ $# == 2 ]] || fail 'invalid arguments'; source_fingerprint "$root"; exit; fi
if [[ "$mode" == install ]]; then
  [[ $# == 3 ]] || fail 'invalid arguments'
  source_bin="$3"; target_bin="$root/coax/bin"
  for name in coax provenance-check provenance.record; do
    [[ -f "$source_bin/$name" && ! -L "$source_bin/$name" ]] || fail "missing or linked artifact: $name"
  done
  mkdir -p "$target_bin"
  staging="$(mktemp -d "$target_bin/.provenance-install.XXXXXXXX")"
  trap 'rm -rf "$staging"' EXIT
  cp "$source_bin/coax" "$staging/coax"
  cp "$source_bin/provenance-check" "$staging/provenance-check"
  cp "$source_bin/provenance.record" "$staging/provenance.record"
  "$0" verify "$root" "$staging/coax" "$staging/provenance-check" "$staging/provenance.record"
  mv "$staging/coax" "$target_bin/coax"
  mv "$staging/provenance-check" "$target_bin/provenance-check"
  mv "$staging/provenance.record" "$target_bin/provenance.record"
  exit
fi
if [[ "$mode" == write ]]; then [[ $# == 6 ]] || fail 'invalid arguments'
elif [[ "$mode" == verify ]]; then [[ $# == 5 ]] || fail 'invalid arguments'
else fail 'invalid arguments'; fi
binary="$3"; helper="$4"; record="$5"
[[ -x "$binary" && ! -L "$binary" && -x "$helper" && ! -L "$helper" ]] || fail 'missing or linked executable'
input_hash="$(fingerprint "$root")"; binary_hash="$(file_hash "$binary")"; helper_hash="$(file_hash "$helper")"
if [[ "$mode" == write ]]; then
  "$helper" "$input_hash" "$6" "$binary_hash" "$binary_hash" "$helper_hash" "$helper_hash" || fail 'compiler inputs changed during bootstrap'
  temp="$(mktemp "$(dirname "$record")/.coax-provenance.XXXXXXXX")"
  trap 'rm -f "$temp"' EXIT
  printf 'coax-provenance-v1\n%s\n%s\n%s\n' "$input_hash" "$binary_hash" "$helper_hash" > "$temp"
  mv "$temp" "$record"; trap - EXIT; exit
fi
[[ -f "$record" && ! -L "$record" ]] || fail 'missing or linked build record'
{
  IFS= read -r schema || fail 'malformed record'
  IFS= read -r saved_input || fail 'malformed record'
  IFS= read -r saved_binary || fail 'malformed record'
  IFS= read -r saved_helper || fail 'malformed record'
  if IFS= read -r extra || [[ -n "${extra:-}" ]]; then fail 'malformed record'; fi
} < "$record"
[[ "$schema" == coax-provenance-v1 ]] || fail 'unsupported record'
# Do not run a substituted helper before comparing its actual bytes.
[[ "$helper_hash" == "$saved_helper" ]] || fail 'helper differs from build record'
"$helper" "$input_hash" "$saved_input" "$binary_hash" "$saved_binary" "$helper_hash" "$saved_helper" || fail 'compiler inputs or binary differ from build record'
