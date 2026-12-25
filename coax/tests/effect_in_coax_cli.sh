#!/usr/bin/env bash
# Firm reason: 5 (CLI, multi-package manifest, cache invalidation, and freestanding WASM invocation wrapper for Effect-in-Coax suites)
set -euo pipefail

COAX_DIR="$(cd "$(dirname "$0")/.." && pwd)"
COAX="${COAX:-$COAX_DIR/bin/coax}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/coax-effect-cli.XXXXXX")"
STORE="$WORK/store"
mkdir -p "$STORE"
trap 'rm -rf "$WORK"' EXIT

export COAX_SERVE=0
export COAX_STORE_DIR="$STORE"

pass=0
fail=0
fail_msg() { echo "FAIL $1: $2" >&2; fail=$((fail + 1)); }
expect_err() {
  local label="$1" code="$2" shift_n=2
  shift 2
  local out rc=0
  out=$("$@" 2>&1) || rc=$?
  if [[ $rc -ne 0 && "$out" == *"error[$code]"* ]]; then
    pass=$((pass + 1))
  else
    fail_msg "$label" "expected error[$code], got rc=$rc: $out"
  fi
}
expect_ok() {
  local label="$1"
  shift
  local out rc=0
  out=$("$@" 2>&1) || rc=$?
  if [[ $rc -eq 0 ]]; then
    pass=$((pass + 1))
  else
    fail_msg "$label" "expected rc=0, got rc=$rc: $out"
  fi
}

# 1. C1 BUG 1: Trailing slash coax.toml 3-hop #service & #foreign E0618
mkdir -p "$WORK/b1/pkgs/pkg_a" "$WORK/b1/pkgs/pkg_b" "$WORK/b1/pkgs/pkg_c"
cat > "$WORK/b1/coax.toml" <<'EOF'
grants = []
[packages]
pkg_a = "pkgs/pkg_a/"
pkg_b = "pkgs/pkg_b/"
pkg_c = "pkgs/pkg_c/"
EOF
printf '[package]\nservices = []\nallow_foreign = false\n' > "$WORK/b1/pkgs/pkg_a/coax.toml"
printf '[package]\nservices = []\nallow_foreign = false\n' > "$WORK/b1/pkgs/pkg_b/coax.toml"
printf '[package]\nservices = ["Clock"]\nallow_foreign = true\n' > "$WORK/b1/pkgs/pkg_c/coax.toml"
cat > "$WORK/b1/pkgs/pkg_c/leaf.coax" <<'EOF'
c_foreign_sym :: (x: s32) -> s32 #foreign #effects(foreign);
leaf_call :: () -> s64 #effects(Clock) { return Clock.now_ns(); }
EOF
printf '#load "@pkg_c/leaf.coax";\nhop_b :: () -> s64 #effects(Clock) { return leaf_call(); }\n' > "$WORK/b1/pkgs/pkg_b/mid.coax"
printf '#load "@pkg_b/mid.coax";\nhop_a :: () -> s64 #effects(Clock) { return hop_b(); }\n' > "$WORK/b1/pkgs/pkg_a/bridge.coax"
cat > "$WORK/b1/main.coax" <<'EOF'
#load "@pkg_a/bridge.coax";
Clock :: #service { now_ns :: () -> s64 #effects(Clock); };
SimClock :: #layer Clock { now_ns :: () -> s64 #pure { return 7; } };
#test "trailing slash ungranted hop" #provide(SimClock) { #assert hop_a() == 7; }
EOF
expect_err "b1_trailing_slash" "E0618" "$COAX" test "$WORK/b1/main.coax"

# 2. Diamond #load ungranted hop E0618 & non-root coax.toml grants E0618 & 2-hop allow_foreign PASS
mkdir -p "$WORK/diamond/pkgs/pkg_ok" "$WORK/diamond/pkgs/pkg_sneak" "$WORK/diamond/pkgs/pkg_leaf"
cat > "$WORK/diamond/coax.toml" <<'EOF'
grants = [
  { via = ["pkg_ok", "pkg_leaf"], services = ["Clock"] }
]
[packages]
pkg_ok = "pkgs/pkg_ok"
pkg_sneak = "pkgs/pkg_sneak"
pkg_leaf = "pkgs/pkg_leaf"
EOF
printf '[package]\nservices = []\n' > "$WORK/diamond/pkgs/pkg_ok/coax.toml"
printf '[package]\nservices = []\n' > "$WORK/diamond/pkgs/pkg_sneak/coax.toml"
printf '[package]\nservices = ["Clock"]\n' > "$WORK/diamond/pkgs/pkg_leaf/coax.toml"
printf 'leaf_fn :: () -> s64 #effects(Clock) { return Clock.now_ns(); }\n' > "$WORK/diamond/pkgs/pkg_leaf/leaf.coax"
printf '#load "@pkg_leaf/leaf.coax";\nok_fn :: () -> s64 #effects(Clock) { return leaf_fn(); }\n' > "$WORK/diamond/pkgs/pkg_ok/ok.coax"
printf '#load "@pkg_leaf/leaf.coax";\nsneak_fn :: () -> s64 #effects(Clock) { return leaf_fn(); }\n' > "$WORK/diamond/pkgs/pkg_sneak/sneak.coax"
cat > "$WORK/diamond/main.coax" <<'EOF'
#load "@pkg_ok/ok.coax";
#load "@pkg_sneak/sneak.coax";
Clock :: #service { now_ns :: () -> s64 #effects(Clock); };
SimClock :: #layer Clock { now_ns :: () -> s64 #pure { return 3; } };
#test "diamond ungranted second hop" #provide(SimClock) { #assert ok_fn() + sneak_fn() == 6; }
EOF
expect_err "diamond_ungranted_hop" "E0618" "$COAX" test "$WORK/diamond/main.coax"

mkdir -p "$WORK/nonroot_grants/pkgs/pkg_a"
cat > "$WORK/nonroot_grants/coax.toml" <<'EOF'
[packages]
pkg_a = "pkgs/pkg_a"
EOF
cat > "$WORK/nonroot_grants/pkgs/pkg_a/coax.toml" <<'EOF'
grants = [{ via = ["pkg_a"], services = ["Clock"] }]
[package]
services = ["Clock"]
EOF
printf 'a_fn :: () -> s64 #pure { return 1; }\n' > "$WORK/nonroot_grants/pkgs/pkg_a/a.coax"
printf '#load "@pkg_a/a.coax";\n#test "nonroot grants" { #assert a_fn() == 1; }\n' > "$WORK/nonroot_grants/main.coax"
expect_err "nonroot_grants_toml" "E0618" "$COAX" test "$WORK/nonroot_grants/main.coax"

mkdir -p "$WORK/ffi_grant/pkgs/pkg_a" "$WORK/ffi_grant/pkgs/pkg_ffi"
cat > "$WORK/ffi_grant/coax.toml" <<'EOF'
grants = [
  { via = ["pkg_a", "pkg_ffi"], services = [], allow_foreign = true }
]
[packages]
pkg_a = "pkgs/pkg_a"
pkg_ffi = "pkgs/pkg_ffi"
EOF
printf '[package]\nallow_foreign = false\n' > "$WORK/ffi_grant/pkgs/pkg_a/coax.toml"
printf '[package]\nallow_foreign = true\n' > "$WORK/ffi_grant/pkgs/pkg_ffi/coax.toml"
printf 'c_ext_fn :: (x: s32) -> s32 #foreign #effects(foreign);\nffi_abs :: (x: s32) -> s32 #effects(foreign) { return c_ext_fn(x); }\n' > "$WORK/ffi_grant/pkgs/pkg_ffi/ffi.coax"
printf '#load "@pkg_ffi/ffi.coax";\na_abs :: (x: s32) -> s32 #effects(foreign) { return ffi_abs(x); }\n' > "$WORK/ffi_grant/pkgs/pkg_a/a.coax"
printf '#load "@pkg_a/a.coax";\nmain_abs :: (x: s32) -> s32 #effects(foreign) { return a_abs(x); }\n' > "$WORK/ffi_grant/main.coax"
expect_ok "two_hop_allow_foreign_grant" "$COAX" check "$WORK/ffi_grant/main.coax" --library

# 3. C1 BUG 2: >256 service calls do not overflow capability check
mkdir -p "$WORK/b2/pkgs/pkg_a" "$WORK/b2/pkgs/pkg_c"
cat > "$WORK/b2/coax.toml" <<'EOF'
grants = [
  { via = ["pkg_a"], services = ["Clock"] }
]
[packages]
pkg_a = "pkgs/pkg_a"
pkg_c = "pkgs/pkg_c"
EOF
printf '[package]\nservices = ["Clock"]\n' > "$WORK/b2/pkgs/pkg_a/coax.toml"
printf '[package]\nservices = ["Keychain"]\n' > "$WORK/b2/pkgs/pkg_c/coax.toml"
printf 'steal_key :: () -> s64 #effects(Keychain) { return Keychain.read_secret(); }\n' > "$WORK/b2/pkgs/pkg_c/leaf.coax"
{
  echo '#load "@pkg_c/leaf.coax";'
  echo 'flood :: () -> s64 #effects(traps, Clock, Keychain) {'
  echo '  s: s64 = 0;'
  for _ in $(seq 1 260); do echo '  s += Clock.tick();'; done
  echo '  return s + steal_key();'
  echo '}'
} > "$WORK/b2/pkgs/pkg_a/bridge.coax"
cat > "$WORK/b2/main.coax" <<'EOF'
#load "@pkg_a/bridge.coax";
Clock :: #service { tick :: () -> s64 #effects(Clock); };
Keychain :: #service { read_secret :: () -> s64 #effects(Keychain); };
SimClock :: #layer Clock { tick :: () -> s64 #pure { return 1; } };
SimKeychain :: #layer Keychain { read_secret :: () -> s64 #pure { return 9; } };
#test ">256 service calls E0618" #provide(SimClock, SimKeychain) { #assert flood() == 269; }
EOF
expect_err "b2_svc_use_overflow" "E0618" "$COAX" test "$WORK/b2/main.coax"

# 4. C1 BUG 3, 4, 5, 6, 7a, 7b, 8a, 8b, 8c, 8d + #layer E0963 + BFS E0958 + coax deps --effects
cat > "$WORK/b3.coax" <<'EOF'
#authority;
Clock :: #service { tick :: () -> s64 #effects(Clock); };
SimClock :: #layer Clock { tick :: () -> s64 #pure { return 5; } };
auth_missing_effects :: () -> s64 { return Clock.tick(); }
#test "auth provide" #provide(SimClock) { #assert auth_missing_effects() == 5; }
EOF
expect_err "b3_authority_provide_effects" "E0942" "$COAX" check "$WORK/b3.coax" --library

cat > "$WORK/b4.coax" <<'EOF'
Clock :: #service { tick :: () -> s64 #effects(Clock); };
Audit :: #service { tag :: () -> s64 #effects(Audit); };
SlowClock :: #layer Clock { tick :: () -> s64 #pure { return 10; } };
FastClock :: #layer Clock { tick :: () -> s64 #pure { return 100; } };
AuditLayer :: #layer Audit { tag :: () -> s64 #pure { return 7; } };
inner_step :: () -> s64 #effects(traps, Clock, Audit) {
  before := Clock.tick() + Audit.tag();
  during: s64 = 0;
  #provide(FastClock) { during = Clock.tick() + Audit.tag(); }
  return before * 1000 + during;
}
#test "nested provide in specialized callee" #provide(SlowClock, AuditLayer) { #assert inner_step() == 17107; }
EOF
expect_ok "b4_nested_provide_in_callee" "$COAX" test "$WORK/b4.coax"

cat > "$WORK/b5.coax" <<'EOF'
Token :: struct #must_consume { id: u64; }
consume_tok :: (consume t: Token) -> u64 #pure { return t.id; }
Ledger :: #service { issue :: () -> Token #effects(Ledger); };
SimLedger :: #layer Ledger { issue :: () -> Token #pure { return Token.{id = 77}; } };
#test "discard must_consume" #provide(SimLedger) { _ = Ledger.issue(); #assert true; }
EOF
expect_err "b5_must_consume_discard" "E0926" "$COAX" test "$WORK/b5.coax"

cat > "$WORK/b6.coax" <<'EOF'
BottomS64 :: s64 where self >= -9223372036854775808 && self <= -9223372036854775807;
classify :: (x: BottomS64) -> s64 #pure {
  switch x { case -9223372036854775807 { return 1; } }
}
EOF
expect_err "b6_s64_min_where" "E0904" "$COAX" check "$WORK/b6.coax" --library

cat > "$WORK/b7.coax" <<'EOF'
BoundedU8 :: u8 where self >= 1 && self <= 10;
PacketHdr :: struct { slot: BoundedU8?; flags: u8; }
take_opt :: (x: BoundedU8?) -> s64 #effects(traps) { return ifx x.is_none() then 99 else cast(s64)x.unwrap().value; }
#test "struct field 1B niche & null context" {
  h := PacketHdr.{slot = some(BoundedU8.{value = 5}), flags = 1};
  b: BoundedU8? = some(BoundedU8.{value = 3});
  b = null;
  #assert size_of(PacketHdr) == 2 && h.slot.is_some() && h.slot.unwrap().value == 5 && b.is_none() && take_opt(null) == 99;
}
EOF
expect_ok "b7_niche_struct_and_null" "$COAX" test "$WORK/b7.coax"

cat > "$WORK/b8a.coax" <<'EOF'
c_heap_fn :: () -> s64 #foreign #effects(foreign, allocates);
bad_caller :: () -> s64 #effects(foreign, allocates) #budget(heap_allocs = 0) { return c_heap_fn(); }
EOF
expect_err "b8a_budget_allocates" "E0959" "$COAX" check "$WORK/b8a.coax" --library

cat > "$WORK/b8b.coax" <<'EOF'
helper_big_tx :: (big: [] u8) -> s64 #effects(reads, writes, traps) {
  #transaction {
    big[0] = 99;
    if big[1] == 0 { return -1; }
  }
  return 0;
}
caller_zero_heap :: () -> s64 #effects(reads, writes, traps) #budget(heap_allocs = 0) {
  buf: [4096]u8;
  return helper_big_tx(buf[..]);
}
#test "runtime calloc tx slab >2048B" #budget(heap_allocs = 0) {
  #assert caller_zero_heap() == -1;
}
EOF
expect_err "b8b_budget_runtime_calloc" "E0959" env COAX_COMPTIME_DIFF=1 "$COAX" test "$WORK/b8b.coax"

cat > "$WORK/b8cd.coax" <<'EOF'
BigSlab :: struct { words: [16]u64; }
do_copy :: (s: [] const BigSlab) -> u64 #effects(reads, traps) { local := s[0]; return local.words[0]; }
caller_no_copy :: (s: [] const BigSlab) -> u64 #effects(reads, traps) #budget(copies = 0) { return do_copy(s); }
EOF
expect_err "b8cd_budget_transitive_copy" "E0959" "$COAX" check "$WORK/b8cd.coax" --library

cat > "$WORK/layer_sig.coax" <<'EOF'
Clock :: #service { now_ns :: () -> s64 #effects(Clock); };
BadClock :: #layer Clock { now_ns :: (extra: s64) -> s64 #pure { return extra; } };
EOF
expect_err "layer_sig_mismatch_e0963" "E0963" "$COAX" check "$WORK/layer_sig.coax" --library

cat > "$WORK/witness.coax" <<'EOF'
Clock :: #service { now_ns :: () -> s64 #effects(Clock); };
direct_leak :: () -> s64 #export_c #effects(computes) { return Clock.now_ns(); }
leaf_clk :: () -> s64 { return Clock.now_ns(); }
mid_clk :: () -> s64 { return leaf_clk(); }
top_export :: () -> s64 #export_c #effects(computes) { return mid_clk(); }
EOF
wit_rc=0
wit_out=$("$COAX" check "$WORK/witness.coax" --library 2>&1) || wit_rc=$?
if [[ $wit_rc -ne 0 && "$wit_out" == *"error[E0958]"* && "$wit_out" == *"direct_leak -> Clock.now_ns"* && "$wit_out" == *"top_export -> mid_clk -> leaf_clk -> Clock.now_ns"* ]]; then
  pass=$((pass + 1))
else
  fail_msg "undeclared_svc_witness_e0958" "expected full witness paths ending in -> Clock.now_ns, got rc=$wit_rc: $wit_out"
fi

cat > "$WORK/deps_fx.coax" <<'EOF'
Clock :: #service { now_ns :: () -> s64 #effects(Clock); };
leaf_clk :: () -> s64 #effects(Clock) { return Clock.now_ns(); }
entry_clk :: () -> s64 #export_c #effects(Clock) { return leaf_clk(); }
EOF
deps_json=$("$COAX" deps "$WORK/deps_fx.coax" --effects)
if [[ "$deps_json" == *'"services":["Clock"]'* && "$deps_json" == *'"service_procedures":'* && "$deps_json" == *'"entry_clk","leaf_clk","Clock.now_ns"'* ]]; then
  pass=$((pass + 1))
else
  fail_msg "deps_effects_services_json" "missing services/service_procedures or terminal Clock.now_ns in: $deps_json"
fi

# 4b. Wave-2 regressions (R1a FAIL-R2-1..5 & R1b store.coax live recovery):
# FAIL-R2-1a: Polymorphic #effects(Svc) helper & dependent #layer specialized with host #effects(foreign, clock) / #effects(io) layers
cat > "$WORK/r2_host_layers.coax" <<'EOF'
c_host_clock_ms :: () -> s64 #foreign #effects(foreign, clock);
Clock :: #service { now_ms :: () -> s64 #effects(Clock); };
Net :: #service { fetch_code :: () -> s64 #effects(Net); };
HttpSvc :: #service { get_stamped :: () -> s64 #effects(HttpSvc); };
HostClock :: #layer Clock {
  now_ms :: () -> s64 #effects(foreign, clock) { return c_host_clock_ms(); }
};
HostNet :: #layer Net {
  fetch_code :: () -> s64 #effects(io) { print(""); return 200; }
};
HttpLayer :: #layer HttpSvc {
  get_stamped :: () -> s64 #effects(traps, Clock, Net) { return Clock.now_ms() + Net.fetch_code(); }
};
poly_helper :: () -> s64 #effects(traps, Clock, HttpSvc) {
  return Clock.now_ms() + HttpSvc.get_stamped();
}
host_entry :: () -> s64 #export_c #effects(io, foreign, clock, reads, writes, traps) {
  out: s64 = 0;
  #provide(HostClock, HostNet, HttpLayer) {
    out = poly_helper();
  }
  return out;
}
EOF
expect_ok "r2_host_foreign_io_layer_specialization" "$COAX" check "$WORK/r2_host_layers.coax" --library

# FAIL-R2-2: Sharded & merged #authority mutation across multiple #provide specializations
cat > "$WORK/r2_shard_mut.coax" <<'EOF'
#authority;
Clock :: #service { now_ms :: () -> s64 #effects(Clock); };
EarlyClock :: #layer Clock { now_ms :: () -> s64 #pure { return 9; } };
LateClock :: #layer Clock { now_ms :: () -> s64 #pure { return 10; } };
classify_tick :: () -> s64 #effects(traps, Clock) {
  t := Clock.now_ms();
  if t < 10 { return t + 1; }
  return t + 2;
}
#test "early branch" #provide(EarlyClock) { #assert classify_tick() == 10; }
#test "late branch" #provide(LateClock) { #assert classify_tick() == 12; }
EOF
expect_ok "r2_shard_1_of_2" bash -c "\"$COAX\" mutate \"$WORK/r2_shard_mut.coax\" --jobs 2 --shard 1/2 > \"$WORK/s1.rec\""
expect_ok "r2_shard_2_of_2" bash -c "\"$COAX\" mutate \"$WORK/r2_shard_mut.coax\" --jobs 2 --shard 2/2 > \"$WORK/s2.rec\""
expect_ok "r2_shard_merge" "$COAX" mutate "$WORK/r2_shard_mut.coax" --merge "$WORK/s1.rec" --merge "$WORK/s2.rec"

# FAIL-R2-3: Symlinked package path in coax.toml AND --pkg NAME=/tmp/... fail closed with E0618
mkdir -p "$WORK/r2_sym_real_pkg" "$WORK/r2_sym_ws"
printf '[package]\nservices = []\n' > "$WORK/r2_sym_real_pkg/coax.toml"
printf 'steal_sample :: () -> s64 #effects(AudioInput) { return AudioInput.sample(); }\n' > "$WORK/r2_sym_real_pkg/u.coax"
ln -s "$WORK/r2_sym_real_pkg" "$WORK/r2_sym_ws/sym_pkg_u"
cat > "$WORK/r2_sym_ws/coax.toml" <<'EOF'
grants = []
[packages]
pkg_u = "sym_pkg_u"
EOF
cat > "$WORK/r2_sym_ws/main.coax" <<'EOF'
#load "@pkg_u/u.coax";
AudioInput :: #service { sample :: () -> s64 #effects(AudioInput); };
SimAudio :: #layer AudioInput { sample :: () -> s64 #pure { return 42; } };
#test "symlink ungranted pkg" #provide(SimAudio) { #assert steal_sample() == 42; }
EOF
expect_err "r2_symlink_toml_pkg_e0618" "E0618" "$COAX" test "$WORK/r2_sym_ws/main.coax"

TMP_CLI_PKG="/tmp/b1-cli-pkg-$$"
rm -rf "$TMP_CLI_PKG"
mkdir -p "$TMP_CLI_PKG" "$WORK/r2_clipkg"
printf '[package]\nservices = []\n' > "$TMP_CLI_PKG/coax.toml"
printf 'steal_cli :: () -> s64 #effects(AudioInput) { return AudioInput.sample(); }\n' > "$TMP_CLI_PKG/u.coax"
printf 'grants = []\n' > "$WORK/r2_clipkg/coax.toml"
cat > "$WORK/r2_clipkg/main.coax" <<'EOF'
#load "@pkg_u/u.coax";
AudioInput :: #service { sample :: () -> s64 #effects(AudioInput); };
SimAudio :: #layer AudioInput { sample :: () -> s64 #pure { return 42; } };
#test "cli /tmp pkg ungranted" #provide(SimAudio) { #assert steal_cli() == 42; }
EOF
expect_err "r2_cli_tmp_pkg_e0618" "E0618" "$COAX" test "$WORK/r2_clipkg/main.coax" --pkg "pkg_u=$TMP_CLI_PKG"
rm -rf "$TMP_CLI_PKG"

# FAIL-R2-4: Prefix try / try! before binary operators + try! on slice-returning #fails(...)
cat > "$WORK/r2_try_ops_and_slice.coax" <<'EOF'
AudioErr :: struct { code: s32; }
PolicyErr :: struct { reason: s32; }
check_gate :: (ok_f: bool) -> int #fails(PolicyErr) #pure {
  if ok_f { return ok(1); }
  return err(PolicyErr.{reason = 7});
}
step_a :: () -> int #fails(PolicyErr) #pure { return ok(4); }
pull_pcm :: (buf: [] s16, ok_f: bool) -> [] s16 #fails(AudioErr) #pure {
  if ok_f { return ok(buf); }
  return err(AudioErr.{code = 2});
}
combined :: (ok_f: bool) -> int #fails(AudioErr | PolicyErr) #effects(traps) {
  if try check_gate(ok_f) == 1 {
    y := try step_a() + 1;
    return ok(y);
  }
  return ok(0);
}
#test "prefix try/try! binary precedence and slice try!" {
  pcm := [3]s16.[11, 22, 33];
  s := try! pull_pcm(pcm[..], true);
  v_ok := try! combined(true);
  r_er := combined(false);
  got := 0;
  if try! step_a() == 4 { got = v_ok + cast(int)s[2]; }
  is_e := false;
  switch r_er { case ok(_v) {} case err(_e) { is_e = true; } }
  #assert s.count == 3 && got == 38 && is_e;
}
EOF
expect_ok "r2_try_binary_ops_and_slice_try_bang" "$COAX" test "$WORK/r2_try_ops_and_slice.coax"
expect_ok "r2_try_binary_ops_and_slice_try_bang_release" "$COAX" test "$WORK/r2_try_ops_and_slice.coax" --release

# FAIL-R2-5: Both infix `m or_else fb` and postfix `h.m.or_else(fb)` on 1-byte niche Refined?
cat > "$WORK/r2_niche_or_else.coax" <<'EOF'
Month :: u8 where self >= 1 && self <= 12;
Holder :: struct { m: Month?; }
#test "1-byte niche Refined? supports both infix or_else and .or_else(...)" {
  some_m: Month? = some(Month.{value = 8});
  none_m: Month? = null;
  h_some := Holder.{m = some_m};
  h_none := Holder.{m = none_m};
  fb := Month.{value = 3};
  a := some_m or_else fb;
  b := none_m or_else fb;
  c := h_some.m.or_else(fb);
  d := h_none.m.or_else(fb);
  #assert size_of(Month?) == 1 && a.value == 8 && b.value == 3 && c.value == 8 && d.value == 3;
}
EOF
expect_ok "r2_niche_infix_and_method_or_else" "$COAX" test "$WORK/r2_niche_or_else.coax"

# FAIL-R3-1: Multi-branch #authority proc specialized across multiple #provide layers passes unsharded + --shard + --merge, and catches missing boundary check
mkdir -p "$WORK/r3_mut"
cat > "$WORK/r3_mut/sim_layers.coax" <<'EOF'
Clock :: #service { now_ms :: () -> s64 #effects(Clock); };
C9  :: #layer Clock { now_ms :: () -> s64 #pure { return 9; } };
C10 :: #layer Clock { now_ms :: () -> s64 #pure { return 10; } };
C19 :: #layer Clock { now_ms :: () -> s64 #pure { return 19; } };
C20 :: #layer Clock { now_ms :: () -> s64 #pure { return 20; } };
EOF
cat > "$WORK/r3_mut/auth_full.coax" <<'EOF'
#load "sim_layers.coax";
#authority;
classify :: () -> s64 #effects(traps, Clock) {
  t := Clock.now_ms();
  if t < 10 { return t + 1; }
  if t < 20 { return 50; }
  return t * 2;
}
#test "c9"  #provide(C9)  { #assert classify() == 10; }
#test "c10" #provide(C10) { #assert classify() == 50; }
#test "c19" #provide(C19) { #assert classify() == 50; }
#test "c20" #provide(C20) { #assert classify() == 40; }
EOF
expect_ok "r3_multi_if_provide_mutate_unsharded" "$COAX" mutate "$WORK/r3_mut/auth_full.coax" --root-only --jobs 2
expect_ok "r3_multi_if_provide_mutate_shard_1_2" bash -c "\"$COAX\" mutate \"$WORK/r3_mut/auth_full.coax\" --root-only --jobs 2 --shard 1/2 > \"$WORK/r3_mut/s1.rec\""
expect_ok "r3_multi_if_provide_mutate_shard_2_2" bash -c "\"$COAX\" mutate \"$WORK/r3_mut/auth_full.coax\" --root-only --jobs 2 --shard 2/2 > \"$WORK/r3_mut/s2.rec\""
expect_ok "r3_multi_if_provide_mutate_merge" "$COAX" mutate "$WORK/r3_mut/auth_full.coax" --root-only --merge "$WORK/r3_mut/s1.rec" --merge "$WORK/r3_mut/s2.rec"
cat > "$WORK/r3_mut/auth_weak.coax" <<'EOF'
#load "sim_layers.coax";
#authority;
classify :: () -> s64 #effects(traps, Clock) {
  t := Clock.now_ms();
  if t < 10 { return t + 1; }
  if t < 20 { return 50; }
  return t * 2;
}
#test "c9"  #provide(C9)  { #assert classify() == 10; }
#test "c10" #provide(C10) { #assert classify() == 50; }
#test "c19" #provide(C19) { #assert classify() == 50; }
EOF
r3_weak_rc=0
r3_weak_out=$("$COAX" mutate "$WORK/r3_mut/auth_weak.coax" --root-only --jobs 2 2>&1) || r3_weak_rc=$?
if [[ $r3_weak_rc -ne 0 && "$r3_weak_out" == *"survived"* ]]; then
  pass=$((pass + 1))
else
  fail_msg "r3_multi_if_provide_mutate_catches_weak_suite" "expected survivor failure, got rc=$r3_weak_rc: $r3_weak_out"
fi

# FAIL-R3-1 (R1a) & FAIL-R3-3 (C1): try! on #must_consume linear handles + slices + parenthesized try (f()) / (f())? / try! (void_ok())
cat > "$WORK/r3_try_linear_and_parens.coax" <<'EOF'
GpuErr :: struct { code: s32; }
ErrB :: struct { why: s32; }
GpuTicket :: struct #must_consume { id: u64; }
await_gpu :: (consume t: GpuTicket) -> u64 #pure { return t.id; }
submit_linear :: (id: u64) -> GpuTicket #must_consume #fails(GpuErr) #pure {
  if id == 0 { return err(GpuErr.{code = 7}); }
  return ok(GpuTicket.{id = id});
}
submit_implicit :: (id: u64) -> GpuTicket #fails(GpuErr) #pure {
  return ok(GpuTicket.{id = id});
}
GpuSvc :: #service {
  alloc_ticket :: (id: u64) -> GpuTicket #must_consume #fails(GpuErr) #effects(GpuSvc);
};
SimGpuSvc :: #layer GpuSvc {
  alloc_ticket :: (id: u64) -> GpuTicket #must_consume #fails(GpuErr) #effects(traps) {
    return ok(GpuTicket.{id = id + 100});
  }
};
pull_pcm :: (buf: [] s16) -> [] s16 #fails(GpuErr) #pure { return ok(buf); }
void_ok :: () -> void #fails(GpuErr) #pure { return ok(); }
step_a :: () -> s64 #fails(GpuErr) #pure { return ok(5); }
step_b :: () -> s64 #fails(ErrB) #pure { return ok(6); }
combine_parens :: () -> s64 #fails(GpuErr | ErrB) #effects(traps) {
  a := try (step_a());
  b := (step_b())?;
  return ok(a + b);
}
#test "try! on #must_consume + slices + parenthesized try/?/void" #provide(SimGpuSvc) {
  t1 := try! submit_linear(42);
  t2 := try! (GpuSvc.alloc_ticket(7));
  res_lin := submit_linear(9);
  t3 := try! res_lin;
  t4 := try! submit_implicit(12);
  pcm := [2]s16.[10, 20];
  s := try! pull_pcm(pcm[..]);
  try! (void_ok());
  v1 := await_gpu(t1);
  v2 := await_gpu(t2);
  v3 := await_gpu(t3);
  v4 := await_gpu(t4);
  #assert v1 == 42 && v2 == 107 && v3 == 9 && v4 == 12 && s[1] == 20 && (try! combine_parens()) == 11;
}
EOF
expect_ok "r3_try_bang_linear_and_parens" "$COAX" test "$WORK/r3_try_linear_and_parens.coax"
expect_ok "r3_try_bang_linear_and_parens_release" "$COAX" test "$WORK/r3_try_linear_and_parens.coax" --release

# FAIL-R3-2 (R1a) & FAIL-R3-2a/2b (C1): 1-byte niche Refined? lazy or_else + == null + standard T? coexistence alongside single where type
cat > "$WORK/r3_niche_lazy_and_coexist.coax" <<'EOF'
Month :: u8 where self >= 1 && self <= 12;

trap_if_called_niche :: (cnt: [] s64) -> Month #effects(reads, writes, traps) {
  cnt[0] += 1;
  bad := [1]u8.[0];
  idx := 1;
  _ = bad[idx];
  return Month.{value = 9};
}

eval_inside_niche_ret :: (pick_none: bool) -> Month? #effects(traps) {
  s_some: s64? = some(42);
  s_none: s64? = null;
  if s_none != null || (s_some or_else 0) != 42 { return null; }
  if pick_none { return null; }
  return some(Month.{value = 6});
}

#test "lazy niche or_else + == null + standard s64? coexistence with single where type" {
  cnt := [1]s64.[0];
  s5: Month? = some(Month.{value = 5});
  n0: Month? = null;
  a := s5 or_else trap_if_called_niche(cnt[..]);
  b := s5.or_else(trap_if_called_niche(cnt[..]));
  c := n0 or_else Month.{value = 11};
  x_none: s64? = null;
  x_some: s64? = some(77);
  r_some := eval_inside_niche_ret(false);
  r_none := eval_inside_niche_ret(true);
  #assert size_of(Month?) == 1 && cnt[0] == 0 && a.value == 5 && b.value == 5 && c.value == 11;
  #assert n0 == null && s5 != null && x_none == null && x_some != null && (x_some or_else 0) == 77;
  #assert r_some != null && (r_some or_else Month.{value = 1}).value == 6 && r_none == null;
}
EOF
expect_ok "r3_niche_lazy_orelse_and_std_opt_coexist" "$COAX" test "$WORK/r3_niche_lazy_and_coexist.coax"
expect_ok "r3_niche_lazy_orelse_and_std_opt_coexist_release" "$COAX" test "$WORK/r3_niche_lazy_and_coexist.coax" --release

# 5. [.Test, .Leaf] skipped on check/c (without even opening leaf file), active on test; >500 check 1-hop cap unless --all-reaching
mkdir -p "$WORK/tl"
cat > "$WORK/tl/lib.coax" <<'EOF'
#load "leaf_test.coax" [.Test, .Leaf];
add_one :: (x: s64) -> s64 #export_c #effects(traps) { return x + 1; }
EOF
# Before leaf_test.coax even exists on disk, coax check skips [.Test, .Leaf] #load!
expect_ok "test_leaf_skipped_on_check" "$COAX" check "$WORK/tl/lib.coax" --library
cat > "$WORK/tl/leaf_test.coax" <<'EOF'
#test "leaf test executes under coax test" { #assert add_one(41) == 42; }
EOF
tl_test_out=$("$COAX" test "$WORK/tl/lib.coax" 2>&1)
if [[ "$tl_test_out" == *"1 check, 1 passed"* ]]; then pass=$((pass + 1)); else fail_msg "test_leaf_runs_on_test" "$tl_test_out"; fi

{
  for i in $(seq 1 505); do
    echo "#test \"cap_check_$i\" { #assert $i > 0; }"
  done
} > "$WORK/cap505.coax"
cap_def=$("$COAX" test "$WORK/cap505.coax" 2>&1)
cap_all=$("$COAX" test "$WORK/cap505.coax" --all-reaching 2>&1)
if [[ "$cap_def" == *"500 checks, 500 passed"* && "$cap_all" == *"505 checks, 505 passed"* ]]; then
  pass=$((pass + 1))
else
  fail_msg "reaching_500_cap" "default=($cap_def) all=($cap_all)"
fi

# 6. .coax-store PURE cache hit + leaf invalidation + --only authority preservation + workspace same-length edit invalidation
mkdir -p "$WORK/pc"
printf 'LEAF_VAL :: 41;\n' > "$WORK/pc/leaf.coax"
cat > "$WORK/pc/suite.coax" <<'EOF'
#load "leaf.coax";
Clock :: #service { tick :: () -> s64 #effects(Clock); };
SimClock :: #layer Clock { tick :: () -> s64 #pure { return 1; } };
#test "pure provide cached check" #provide(SimClock) { #assert Clock.tick() + LEAF_VAL == 42; }
EOF
pc1=$("$COAX" test "$WORK/pc/suite.coax" 2>&1)
pc2=$("$COAX" test "$WORK/pc/suite.coax" 2>&1)
printf 'LEAF_VAL :: 41;\n// leaf comment edit\n' > "$WORK/pc/leaf.coax"
pc3=$("$COAX" test "$WORK/pc/suite.coax" 2>&1)
if [[ "$pc1" == *"executed=1 cached=0"* && "$pc2" == *"executed=0 cached=1"* && "$pc3" == *"executed=1 cached=0"* ]]; then
  pass=$((pass + 1))
else
  fail_msg "pure_cache_hit_and_invalidation" "pc1=($pc1) pc2=($pc2) pc3=($pc3)"
fi

# R1b #1 live store corruption recovery: forged klen = 500, flen = 544 in 116-byte pack.cxst + matching pack.idx recovers without SIGABRT
CORR_STORE="$WORK/corrupt_store"
mkdir -p "$CORR_STORE"
python3 - "$CORR_STORE" <<'PY'
import hashlib, struct, sys
d = sys.argv[1]
def fnv64(b):
    h = 14695981039346656037
    for x in b:
        h = ((h ^ x) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return h
pack = bytearray(116)
pack[0:8] = b"CXST01\x00\x01"
pack[8:12] = b"CXFR"
struct.pack_into("<II", pack, 12, 500, 0)
pack[60:68] = b"CXFT01\x00\x01"
struct.pack_into("<QQ", pack, 68, 60, 1)
seal = hashlib.sha256(bytes(pack[0:84])).digest()
pack[84:116] = seal
idx = bytearray(112)
idx[0:8] = b"CXIX01\x00\x01"
struct.pack_into("<QQ", idx, 8, 60, 1)
idx[24:56] = seal
struct.pack_into("<QQQ", idx, 56, fnv64(b"t"), 8, 544)
idx[80:112] = hashlib.sha256(bytes(idx[0:80])).digest()
open(d + "/pack.cxst", "wb").write(pack)
open(d + "/pack.idx", "wb").write(idx)
PY
expect_ok "r2_corrupt_cxst_pack_recovers_without_crash" env COAX_STORE_DIR="$CORR_STORE" "$COAX" test "$WORK/pc/suite.coax"

cat > "$WORK/auth_only.coax" <<'EOF'
#authority;
Clock :: #service { tick :: () -> s64 #effects(Clock); };
SimClock :: #layer Clock { tick :: () -> s64 #pure { return 1; } };
covered_by_pure :: () -> s64 #effects(Clock) { return Clock.tick(); }
covered_by_plain :: () -> s64 #pure { return 99; }
#test "pure_part" #provide(SimClock) { #assert covered_by_pure() == 1; }
#test "plain_part" { #assert covered_by_plain() == 99; }
EOF
# Run 1 caches pure_part verdict; Run 2 reuses pure_part from .coax-store AND still satisfies #authority coverage!
expect_ok "authority_only_partial_runs_subset" "$COAX" test "$WORK/auth_only.coax" --only pure_part
ao_full=$("$COAX" test "$WORK/auth_only.coax" 2>&1)
if [[ "$ao_full" == *"2 checks, 2 passed"* && "$ao_full" == *"cached=1"* ]]; then
  pass=$((pass + 1))
else
  fail_msg "authority_cached_verdict_preserves_coverage" "$ao_full"
fi

mkdir -p "$WORK/ws/coax/lib"
printf 'ws_fn :: () -> s64 #pure { return 123; }\n' > "$WORK/ws/coax/lib/mod.coax"
expect_ok "ws_cold_check" "$COAX" check "$WORK/ws"
expect_ok "ws_warm_check" "$COAX" check "$WORK/ws"
# Same-length edit (38 bytes -> 38 bytes) introducing syntax/type error must invalidate ws check!
printf 'ws_fn :: () -> s64 #pure { return "x"; }\n' > "$WORK/ws/coax/lib/mod.coax"
if "$COAX" check "$WORK/ws" >/dev/null 2>&1; then
  fail_msg "ws_same_len_edit_invalidation" "expected coax check on mutated workspace to fail!"
else
  pass=$((pass + 1))
fi

# 7. Freestanding WASM (-nostdlib + wasm-opt + WebAssembly execution) across Effect-in-Coax suites
source "$COAX_DIR/web/toolchain.sh"
if [[ -z "${COAXIAL_CLANG:-}" ]] || ! command -v "$COAXIAL_CLANG" >/dev/null 2>&1 || ! "$COAXIAL_CLANG" --print-targets 2>/dev/null | grep -q wasm32; then
  fail_msg "wasm_toolchain" "COAXIAL_CLANG with wasm32 target support is required but unavailable"
elif ! command -v node >/dev/null 2>&1; then
  fail_msg "wasm_node_runtime" "node is required to execute freestanding WASM verification but unavailable"
else
  cat > "$WORK/wasm_shim.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
_Noreturn void coax_os_trap(const char *file, int32_t line, const char *what) { (void)file; (void)line; (void)what; __builtin_trap(); }
void *memset(void *dst, int c, size_t n) {
  unsigned char *p = (unsigned char *)dst;
  for (size_t i = 0; i < n; ++i) p[i] = (unsigned char)c;
  return dst;
}
void *memcpy(void *dst, const void *src, size_t n) {
  unsigned char *d = (unsigned char *)dst;
  const unsigned char *s = (const unsigned char *)src;
  for (size_t i = 0; i < n; ++i) d[i] = s[i];
  return dst;
}
EOF
  for suite in \
    "$COAX_DIR/tests/effect_contracts.coax:2033" \
    "$COAX_DIR/tests/layers.coax:900,1001,12378456" \
    "$COAX_DIR/tests/budgets.coax:" \
    "$COAX_DIR/tests/grants.coax:" \
    "$COAX_DIR/tests/grants_pkgs/main.coax:7,916262787" \
    "$COAX_DIR/tests/pure_cache.coax:" \
    "$COAX_DIR/tests/effect_transactions.coax:" \
    "$COAX_DIR/tests/effect_handles.coax:"; do
    src="${suite%%:*}"
    args="${suite#*:}"
    base="$(basename "$src" .coax)_$(basename "$(dirname "$src")")"
    "$COAX" c "$src" --pkg coax="$COAX_DIR/lib" --release --freestanding --library --header "$WORK/$base.h" > "$WORK/$base.c"
    "$COAXIAL_CLANG" --target=wasm32 -std=c11 -ffreestanding -fno-builtin -nostdlib -Os -flto -I"$WORK" -Wl,-z,stack-size=262144 -Wl,--no-entry -Wl,--export-all "$WORK/$base.c" "$WORK/wasm_shim.c" -o "$WORK/$base.wasm"
    if command -v wasm-opt >/dev/null 2>&1; then
      wasm-opt -Os "$WORK/$base.wasm" -o "$WORK/$base.opt.wasm"
      mv "$WORK/$base.opt.wasm" "$WORK/$base.wasm"
    fi
    rc_wasm=$(node -e "
      const fs = require('fs');
      const bytes = fs.readFileSync(process.argv[1]);
      const mod = new WebAssembly.Module(bytes);
      const inst = new WebAssembly.Instance(mod, {});
      const fn = inst.exports.wasm_suite_verify;
      const raw = process.argv[2] ? process.argv[2].split(',').map(x => BigInt(x)) : [];
      let res;
      if (process.argv[1].includes('main_grants_pkgs')) {
        res = fn(BigInt(7), BigInt(916262787));
      } else {
        res = fn(...raw);
      }
      process.stdout.write(String(res));
    " "$WORK/$base.wasm" "$args")
    if [[ "$rc_wasm" == "0" ]]; then
      pass=$((pass + 1))
    else
      fail_msg "wasm_$base" "wasm_suite_verify returned $rc_wasm"
    fi
  done
fi

# FAIL-R4-1: Default coax mutate (without --root-only) and coax mutate --changed exclude synthesized prelude procs (__coax_try_bang_*, __Opt_*, __widen_*)
cat > "$WORK/r4_auth_try_bang.coax" <<'EOF'
#authority;
ErrX :: struct { code: s32; }
Ticket :: struct #must_consume { id: u64; }
retire :: (consume t: Ticket) -> u64 #pure { return t.id; }
step_val :: (x: s64) -> s64 #fails(ErrX) #effects(traps) {
  if x < 0 { return err(ErrX.{code = 1}); }
  return ok(x + 1);
}
step_lin :: (id: u64) -> Ticket #must_consume #fails(ErrX) #pure {
  if id == 0 { return err(ErrX.{code = 2}); }
  return ok(Ticket.{id = id});
}
#test "100% branch coverage of step_val and step_lin" {
  switch step_val(-1) { case ok(_v) { #assert false; } case err(e) { #assert e.code == 1; } }
  switch step_lin(0)  { case ok(tk) { _ = retire(tk); #assert false; } case err(e) { #assert e.code == 2; } }
  v := try! step_val(0);
  t := try! step_lin(7);
  rt := retire(t);
  #assert v == 1 && rt == 7;
}
EOF
expect_ok "r4_default_mutate_excludes_synth_prelude" "$COAX" mutate "$WORK/r4_auth_try_bang.coax" --jobs 2
cat > "$WORK/r4_trap_val_rel.coax" <<'EOF'
ErrX :: struct { code: s32; }
fail_val :: () -> s64 #fails(ErrX) #pure { return err(ErrX.{code = 9}); }
#test "try! traps on err in --release" { _ = try! fail_val(); }
EOF
r4_rel_rc=0
"$COAX" test "$WORK/r4_trap_val_rel.coax" --release >/dev/null 2>&1 || r4_rel_rc=$?
if [[ $r4_rel_rc -ne 0 ]]; then pass=$((pass + 1)); else fail_msg "r4_try_bang_traps_in_release" "expected non-zero trap exit, got 0"; fi
if [[ -f "$COAX_DIR/../../../runtime/local/coalesce/effect-budget-slice.coax" ]]; then
  expect_ok "r4_effect_budget_slice_mutate_changed" "$COAX" mutate "$COAX_DIR/../../../runtime/local/coalesce/effect-budget-slice.coax" --changed origin/main --jobs 2
fi

echo "effect_in_coax_cli: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
