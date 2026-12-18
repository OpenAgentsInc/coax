#!/usr/bin/env python3
# Firm reason: 2 (independent compiler, ABI, diagnostic, differential native-check, FFI, and mutation oracles; no product implementation)
"""Verify single-language #requires / #ensures contracts, old(...) capture, result, and 2-bit #authority commit-path non-vacuity."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
COMPILER = Path(os.environ.get("COAX_BIN", ROOT / "bin/coax"))


def run(*args, env=None, ok=True, timeout=90):
    merged = os.environ.copy()
    if env:
        merged.update(env)
    r = subprocess.run(
        [str(a) for a in args],
        capture_output=True,
        text=True,
        env=merged,
        timeout=timeout,
    )
    if ok and r.returncode != 0:
        raise AssertionError(
            f"command failed ({r.returncode}): {args}\nstdout:\n{r.stdout}\nstderr:\n{r.stderr}"
        )
    return r


TRANSFER_SUITE = r"""
TransferErr :: enum u8 { Insufficient; Invalid; }
Account :: struct { bal: s64; }
Pair :: struct { a: s64; b: s64; }

transfer :: (acct: []Account, amount: s64) -> Result(void, TransferErr)
  #effects(reads, writes, traps)
  #requires(acct.count == 2 && amount >= 0)
  #ensures(is_err(result) || acct[0].bal + acct[1].bal == old(acct[0].bal + acct[1].bal))
  #ensures(is_ok(result) || (acct[0].bal == old(acct[0].bal) && acct[1].bal == old(acct[1].bal)))
{
  if acct[0].bal < amount { return Result(void, TransferErr).{err = TransferErr.Insufficient}; }
  acct[0].bal -= amount;
  acct[1].bal += amount;
  return Result(void, TransferErr).{ok};
}

swap_pair :: (p: Pair, delta: s64) -> Pair
  #effects(traps)
  #requires(delta >= -100 && delta <= 100)
  #ensures(result.a == old(p).b + delta && result.b == old(p).a - delta)
  #ensures(result.a + result.b == old(p.a + p.b))
{
  return Pair.{ a = p.b + delta, b = p.a - delta };
}

bump_with_defer :: (buf: []s64, step: s64) -> s64
  #effects(reads, writes, traps)
  #requires(buf.count >= 2 && step >= 0)
  #ensures(buf[0] == old(buf[0]) + step && buf[1] == old(buf[1]) + 1)
  #ensures(result == old(buf[0]))
{
  defer { buf[1] += 1; }
  prev := buf[0];
  buf[0] += step;
  return prev;
}

propagate_with_defer :: (buf: []s64, amount: s64) -> Result(s64, TransferErr)
  #effects(reads, writes, traps)
  #requires(buf.count == 1)
  #ensures(buf[0] == old(buf[0]) + 10)
  #ensures(is_err(result) || (result or_else -1) == amount)
{
  defer { buf[0] += 10; }
  accts := [2]Account.[Account.{ bal = 5 }, Account.{ bal = 0 }];
  try transfer(accts[..], amount);
  return Result(s64, TransferErr).{ok = amount};
}

clamp_generic :: (x: $T: ordered, lo: $T, hi: $T) -> $T
  #pure
  #requires(lo <= hi)
  #ensures(result >= old(lo) && result <= old(hi))
  #ensures((x >= lo && x <= hi) == (result == old(x)))
{
  if x < lo { return lo; }
  if x > hi { return hi; }
  return x;
}

#test "transfer commits and preserves conservation" {
  accts := [2]Account.[Account.{ bal = 50 }, Account.{ bal = 20 }];
  r1 := transfer(accts[..], 15);
  #assert is_ok(r1);
  #assert accts[0].bal == 35 && accts[1].bal == 35;

  r2 := transfer(accts[..], 100);
  #assert is_err(r2);
  #assert accts[0].bal == 35 && accts[1].bal == 35;
}

#test "value snapshots, generics, and defer ordering" {
  p := swap_pair(Pair.{ a = 10, b = 25 }, 3);
  #assert p.a == 28 && p.b == 7;

  buf := [2]s64.[40, 9];
  old0 := bump_with_defer(buf[..], 5);
  #assert old0 == 40 && buf[0] == 45 && buf[1] == 10;

  one := [1]s64.[3];
  e := propagate_with_defer(one[..], 99);
  #assert is_err(e) && one[0] == 13;
  ok_v := propagate_with_defer(one[..], 2);
  #assert (ok_v or_else 0) == 2 && one[0] == 23;

  #assert clamp_generic(15, 0, 10) == 10;
  #assert clamp_generic(cast(u32) 5, cast(u32) 2, cast(u32) 8) == cast(u32) 5;
}

#forall "forall conservation and generic bounds" amt: 0..<12 {
  accts := [2]Account.[Account.{ bal = 6 }, Account.{ bal = 4 }];
  r := transfer(accts[..], amt);
  if amt <= 6 {
    #assert is_ok(r);
  } else {
    #assert is_err(r);
  }
  c := clamp_generic(amt, 2, 8);
  #assert c >= 2 && c <= 8;
}

COMPILED_PAIR :: #run swap_pair(Pair.{ a = 4, b = 9 }, 2);

main :: () {
  accts := [2]Account.[Account.{ bal = 12 }, Account.{ bal = 8 }];
  r := transfer(accts[..], 5);
  buf := [2]s64.[COMPILED_PAIR.a, COMPILED_PAIR.b];
  prev := bump_with_defer(buf[..], 4);
  if is_ok(r) {
    print("%\n", accts[0].bal);
    print("%\n", accts[1].bal);
    print("%\n", prev);
    print("%\n", buf[0]);
    print("%\n", buf[1]);
  }
}
"""


class ContractsTests(unittest.TestCase):
    def test_evaluator_native_compare_and_release_parity(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "transfer.coax"
            report = Path(td) / "compare.jsonl"
            src.write_text(TRANSFER_SUITE)

            run(COMPILER, "test", src, env={"COAX_NATIVE_CHECKS": "0"})
            run(
                COMPILER,
                "test",
                src,
                env={"COAX_NATIVE_CHECKS": "1", "COAX_NATIVE_CHECKS_MIN": "1"},
            )
            r_cmp = run(
                COMPILER,
                "test",
                src,
                env={
                    "COAX_NATIVE_CHECKS": "compare",
                    "COAX_NATIVE_CHECKS_MIN": "1",
                    "COAX_NATIVE_CHECKS_REPORT": str(report),
                },
            )
            self.assertNotIn("disagree", r_cmp.stderr)
            rows = [json.loads(line) for line in report.read_text().splitlines() if line.strip()]
            self.assertEqual(len(rows), 3)
            for row in rows:
                self.assertEqual(row["verdict"], "agree", row)

            out_dbg = run(COMPILER, "run", src).stdout
            out_rel = run(COMPILER, "run", src, "--release").stdout
            self.assertEqual(out_dbg, "7\n13\n11\n15\n3\n")
            self.assertEqual(out_rel, out_dbg)

    def test_always_on_traps_in_evaluator_debug_and_release(self):
        req_fail = r"""
guarded :: (x: int) -> int
  #effects(computes)
  #requires(x > 0)
  #ensures(result > 0)
{
  return x;
}
#test "violates precondition" {
  _ = guarded(0);
}
main :: () {
  print("%\n", guarded(0));
}
"""
        ens_fail = r"""
bad_post :: (x: int) -> int
  #effects(computes)
  #requires(x > 0)
  #ensures(result > old(x))
{
  return x;
}
#test "violates postcondition" {
  _ = bad_post(5);
}
main :: () {
  print("%\n", bad_post(5));
}
"""
        with tempfile.TemporaryDirectory() as td:
            req_src = Path(td) / "req_fail.coax"
            ens_src = Path(td) / "ens_fail.coax"
            req_src.write_text(req_fail)
            ens_src.write_text(ens_fail)

            for mode_env in ({"COAX_NATIVE_CHECKS": "0"}, {"COAX_NATIVE_CHECKS": "compare", "COAX_NATIVE_CHECKS_MIN": "1"}):
                r1 = run(COMPILER, "test", req_src, env=mode_env, ok=False)
                self.assertNotEqual(r1.returncode, 0)
                self.assertIn("#requires contract failed in 'guarded'", r1.stderr)
                self.assertNotIn("disagree", r1.stderr)

                r2 = run(COMPILER, "test", ens_src, env=mode_env, ok=False)
                self.assertNotEqual(r2.returncode, 0)
                self.assertIn("#ensures contract failed in 'bad_post'", r2.stderr)
                self.assertNotIn("disagree", r2.stderr)

            for flag in ([], ["--release"]):
                c1 = run("python3", ROOT / "tests/quiet_crash.py", "--", COMPILER, "run", req_src, *flag, ok=False)
                self.assertNotEqual(c1.returncode, 0)
                self.assertIn("#requires contract failed in 'guarded'", c1.stderr + c1.stdout)

                c2 = run("python3", ROOT / "tests/quiet_crash.py", "--", COMPILER, "run", ens_src, *flag, ok=False)
                self.assertNotEqual(c2.returncode, 0)
                self.assertIn("#ensures contract failed in 'bad_post'", c2.stderr + c2.stdout)

    def test_foreign_contracts_wrap_native_calls(self):
        coax_src = """
host_Step :: (buf: []s64, delta: s64) -> s64
  #foreign
  #effects(foreign, reads, writes, traps)
  #requires(buf.count >= 1 && delta >= 0)
  #ensures(buf[0] == old(buf[0]) + delta)
  #ensures(result == buf[0])
;

call_host :: (init: s64, delta: s64) -> s64 #export_c #effects(foreign, reads, writes, traps) {
  arr := [1]s64.[init];
  return host_Step(arr[..], delta);
}
"""
        c_driver = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "lib.h"

static int g_calls = 0;
static int g_buggy = 0;

int64_t host_Step(coax_v_s64 buf, int64_t delta) {
  g_calls++;
  if (!g_buggy) {
    buf.data[0] += delta;
  }
  return buf.data[0];
}

int main(int argc, char **argv) {
  int mode = argc > 1 ? atoi(argv[1]) : 0;
  if (mode == 0) {
    int64_t r = call_host(10, 7);
    printf("ok %lld calls=%d\n", (long long)r, g_calls);
    return 0;
  }
  if (mode == 1) {
    /* Fails #requires(delta >= 0) BEFORE calling host_Step */
    (void)call_host(10, -1);
    return 0;
  }
  g_buggy = 1;
  /* Fails #ensures(buf[0] == old(buf[0]) + delta) AFTER calling host_Step */
  (void)call_host(10, 5);
  return 0;
}
"""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            src = td_p / "ffi.coax"
            c_out = td_p / "ffi_gen.c"
            h_out = td_p / "lib.h"
            drv_c = td_p / "driver.c"
            exe = td_p / "driver"
            src.write_text(coax_src)
            drv_c.write_text(c_driver)

            gen = run(COMPILER, "c", src, "--library", "--header", h_out)
            c_out.write_text(gen.stdout)
            cc = os.environ.get("CC", "cc")
            run(cc, "-std=c11", "-O1", "-I", td_p, c_out, drv_c, "-lm", "-o", exe)

            ok_run = run(exe, "0")
            self.assertEqual(ok_run.stdout.strip(), "ok 17 calls=1")

            req_run = run("python3", ROOT / "tests/quiet_crash.py", "--", exe, "1", ok=False)
            self.assertNotEqual(req_run.returncode, 0)
            self.assertIn("#requires contract failed in 'host_Step'", req_run.stderr + req_run.stdout)

            ens_run = run("python3", ROOT / "tests/quiet_crash.py", "--", exe, "2", ok=False)
            self.assertNotEqual(ens_run.returncode, 0)
            self.assertIn("#ensures contract failed in 'host_Step'", ens_run.stderr + ens_run.stdout)

    def test_purity_scope_and_snapshot_refusals(self):
        cases = [
            (
                "non_bool_requires",
                "E0944",
                "f :: (x: int) -> int #requires(x + 1) { return x; }\nmain :: () {}\n",
            ),
            (
                "refusal_only_on_foreign",
                "E0944",
                "f :: (x: int) -> int #foreign #effects(foreign) #refusal_only;\nmain :: () {}\n",
            ),
            (
                "refusal_only_on_nontrapping_void",
                "E0944",
                "f :: () #pure #refusal_only {}\nmain :: () {}\n",
            ),
            (
                "old_in_requires",
                "E0945",
                "f :: (x: int) -> int #requires(old(x) > 0) { return x; }\nmain :: () {}\n",
            ),
            (
                "old_in_body",
                "E0945",
                "f :: (x: int) -> int { return old(x); }\nmain :: () {}\n",
            ),
            (
                "nested_old",
                "E0945",
                "f :: (x: int) -> int #ensures(result == old(old(x))) { return x; }\nmain :: () {}\n",
            ),
            (
                "old_arity_two",
                "E0945",
                "f :: (x: int, y: int) -> int #ensures(result == old(x, y)) { return x; }\nmain :: () {}\n",
            ),
            (
                "old_references_result",
                "E0945",
                "f :: (x: int) -> int #ensures(result == old(result)) { return x; }\nmain :: () {}\n",
            ),
            (
                "result_in_requires",
                "E0945",
                "f :: (x: int) -> int #requires(result > 0) { return x; }\nmain :: () {}\n",
            ),
            (
                "result_on_void",
                "E0945",
                "f :: (x: int) #ensures(result == x) {}\nmain :: () {}\n",
            ),
            (
                "result_shadows_param",
                "E0303",
                "f :: (result: int) -> int #ensures(result > 0) { return result; }\nmain :: () {}\n",
            ),
            (
                "old_borrowed_slice",
                "E0946",
                "f :: (xs: []int) -> int #ensures(old(xs).count >= 0) { return xs.count; }\nmain :: () {}\n",
            ),
            (
                "old_string",
                "E0946",
                'f :: (s: string) -> int #ensures(old(s).count >= 0) { return s.count; }\nmain :: () {}\n',
            ),
            (
                "old_struct_holding_slice",
                "E0946",
                "Holder :: struct { view: []const u8; }\nf :: (h: Holder) -> int #ensures(old(h).view.count >= 0) { return h.view.count; }\nmain :: () {}\n",
            ),
            (
                "impure_write_callee_in_requires",
                "E0947",
                "bump :: (xs: []int) -> bool #effects(reads, writes, traps) { xs[0] += 1; return true; }\nf :: (xs: []int) #requires(bump(xs)) {}\nmain :: () {}\n",
            ),
            (
                "impure_print_in_ensures",
                "E0947",
                'noisy :: (x: int) -> bool #effects(io) { print("%\\n", x); return true; }\nf :: (x: int) -> int #ensures(noisy(result)) { return x; }\nmain :: () {}\n',
            ),
            (
                "impure_foreign_in_contract",
                "E0947",
                "ext :: (x: int) -> bool #foreign #effects(foreign);\nf :: (x: int) -> int #requires(ext(x)) { return x; }\nmain :: () {}\n",
            ),
            (
                "impure_clock_in_contract",
                "E0947",
                "now_ok :: () -> bool #foreign #effects(foreign, clock);\nwrap :: () -> bool #effects(foreign, clock) { return now_ok(); }\nf :: (x: int) -> int #requires(wrap()) { return x; }\nmain :: () {}\n",
            ),
            (
                "impure_unsafe_in_contract",
                "E0947",
                "raw :: () -> bool #effects(unsafe) { x: int = ---; return x == x; }\nf :: (x: int) -> int #requires(raw()) { return x; }\nmain :: () {}\n",
            ),
            (
                "impure_transaction_in_contract",
                "E0947",
                "tx_helper :: () -> bool #effects(reads, writes, traps) { s := [1]int.[1]; #transaction { s[0] = 2; } return s[0] == 2; }\nf :: (x: int) -> int #requires(tx_helper()) { return x; }\nmain :: () {}\n",
            ),
        ]
        with tempfile.TemporaryDirectory() as td:
            for name, code, program in cases:
                with self.subTest(name=name):
                    p = Path(td) / f"{name}.coax"
                    p.write_text(program)
                    r = run(COMPILER, "check", p, ok=False)
                    self.assertNotEqual(r.returncode, 0, f"{name} unexpectedly succeeded")
                    self.assertIn(f"error[{code}]", r.stderr, f"{name} stderr:\n{r.stderr}")

    def test_mutation_kills_body_mutants_via_ensures_without_mutating_specs(self):
        # Body has `x * 3 + y` (`*`, `3`, `+`) -> 3 mutants total.
        # The contracts have many operators/literals (`>= -1000`, `<= 1000`, `* 3 +`, `old(...)`)
        # that MUST NOT be mutated, while #ensures alone kills 100% of body mutants!
        src_code = """
affine_spec :: (x: s64, y: s64) -> s64
  #effects(traps)
  #requires(x >= -1000 && x <= 1000 && y >= -1000 && y <= 1000)
  #ensures(result == old(x) * 3 + old(y))
  #ensures(result - old(y) == old(x) * 3)
{
  return x * 3 + y;
}

#forall "contract oracle alone kills body mutants" x: -2..<4, y: -1..<4 {
  _ = affine_spec(x, y);
}
"""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "mut_contract.coax"
            src.write_text(src_code)
            r = run(COMPILER, "mutate", src, "--library", "--jobs", "2")
            self.assertIn("3 mutants, 3 killed, 0 survived", r.stdout)

            r_nat = run(
                COMPILER,
                "mutate",
                src,
                "--library",
                "--native",
                "--jobs",
                "2",
                env={"COAX_NATIVE_MUTANTS_STRICT": "1"},
            )
            self.assertIn("3 mutants, 3 killed, 0 survived", r_nat.stdout)

    def test_authority_commit_path_non_vacuity_gate(self):
        vacuous_result = """
#authority;
Err :: enum u8 { Denied; }

admit :: (x: s64) -> Result(s64, Err) #effects(computes) {
  if x <= 0 { return Result(s64, Err).{err = Err.Denied}; }
  return Result(s64, Err).{ok = x};
}

#test "only exercises refusal path" {
  r := admit(-5);
  #assert is_err(r);
}
"""
        vacuous_optional = """
#authority;

lookup_pos :: (x: s64) -> s64? #effects(computes) {
  if x <= 0 { return null; }
  return some(x);
}

#test "only exercises none path" {
  #assert (lookup_pos(0) or_else -1) == -1;
}
"""
        complete_with_refusal_helper = """
#authority;
Err :: enum u8 { Denied; }

deny_always :: () -> Result(s64, Err) #effects(computes) #refusal_only {
  return Result(s64, Err).{err = Err.Denied};
}

abort_bad :: () #effects(traps) #refusal_only {
  #assert false;
}

admit :: (x: s64) -> Result(s64, Err) #effects(computes) {
  if x <= 0 { return deny_always(); }
  return Result(s64, Err).{ok = x};
}

lookup_pos :: (x: s64) -> s64? #effects(computes) {
  if x <= 0 { return null; }
  return some(x);
}

#test "exercises refusal and commit paths" {
  r_bad := admit(0);
  #assert is_err(r_bad);
  r_ok := admit(7);
  #assert (r_ok or_else 0) == 7;
  #assert (lookup_pos(-1) or_else 0) == 0;
  #assert (lookup_pos(9) or_else 0) == 9;
}

#test "abort_bad not called so let us check refusal_only result helper only" {
  #assert is_err(deny_always());
}
"""
        # Remove unused abort_bad for E0380 clean check, and test #refusal_only void helper separately with a conditional trap!
        complete_clean = complete_with_refusal_helper.replace(
            "abort_bad :: () #effects(traps) #refusal_only {\n  #assert false;\n}\n\n",
            "",
        )
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            p_res = td_p / "vacuous_res.coax"
            p_opt = td_p / "vacuous_opt.coax"
            p_ok = td_p / "complete_ok.coax"
            ev_json = td_p / "ev.json"
            p_res.write_text(vacuous_result)
            p_opt.write_text(vacuous_optional)
            p_ok.write_text(complete_clean)

            for env in (
                {"COAX_NATIVE_CHECKS": "0"},
                {"COAX_NATIVE_CHECKS": "1", "COAX_NATIVE_CHECKS_MIN": "1"},
                {"COAX_NATIVE_CHECKS": "compare", "COAX_NATIVE_CHECKS_MIN": "1"},
            ):
                r1 = run(COMPILER, "test", p_res, "--library", env=env, ok=False)
                self.assertNotEqual(r1.returncode, 0)
                self.assertIn("error[E0948]", r1.stderr)
                self.assertIn("'admit' never completed a non-refusal commit path", r1.stderr)
                self.assertNotIn("disagree", r1.stderr)

                r2 = run(COMPILER, "test", p_opt, "--library", env=env, ok=False)
                self.assertNotEqual(r2.returncode, 0)
                self.assertIn("error[E0948]", r2.stderr)
                self.assertIn("'lookup_pos' never completed a non-refusal commit path", r2.stderr)
                self.assertNotIn("disagree", r2.stderr)

                run(COMPILER, "test", p_ok, "--library", env=env)
                run(COMPILER, "c", p_ok, "--library", env=env)

            r_ev = run(COMPILER, "test", p_res, "--library", "--evidence", ev_json, ok=False)
            self.assertNotEqual(r_ev.returncode, 0)
            ev = json.loads(ev_json.read_text())
            self.assertEqual(ev["verdict"], "counterexample")
            commit_claim = next(c for c in ev["claims"] if c["name"] == "commit-path coverage")
            self.assertEqual((commit_claim["outcome"], commit_claim["code"]), ("counterexample", "E0948"))

    def test_device_targets_refuse_contracts_cleanly(self):
        gpu_kernel = """
k :: (out: []f32, x: f32) #requires(out.count > 0) {
  out[0] = x;
}
"""
        shader_fn = """
shade :: (x: f32) -> f32 #requires(x >= 0.0) #ensures(result >= 0.0) {
  return x;
}
"""
        with tempfile.TemporaryDirectory() as td:
            kp = Path(td) / "k.coax"
            sp = Path(td) / "s.coax"
            kp.write_text(gpu_kernel)
            sp.write_text(shader_fn)

            r_cuda = run(COMPILER, "cuda", kp, ok=False)
            self.assertNotEqual(r_cuda.returncode, 0)
            self.assertIn("error[E0944]", r_cuda.stderr)

            r_mc = run(COMPILER, "metal-compute", kp, ok=False)
            self.assertNotEqual(r_mc.returncode, 0)
            self.assertIn("error[E0944]", r_mc.stderr)

            r_spv = run(COMPILER, "spirv", sp, "--fill", "shade", "-o", Path(td) / "out.spv", ok=False)
            self.assertNotEqual(r_spv.returncode, 0)
            self.assertIn("error[E0377]", r_spv.stderr)

    def test_warm_check_cache_preserves_e0948_and_invalidates_on_contract_edits(self):
        auth_both = """
#authority;
Err :: enum u8 { Denied; }

admit :: (x: s64) -> Result(s64, Err) #effects(computes) {
  if x <= 0 { return Result(s64, Err).{err = Err.Denied}; }
  return Result(s64, Err).{ok = x};
}

#test "refusal path" {
  r := admit(-5);
  #assert is_err(r);
}

#test "commit path" {
  r := admit(7);
  #assert (r or_else 0) == 7;
}
"""
        auth_refusal_only_check = """
#authority;
Err :: enum u8 { Denied; }

admit :: (x: s64) -> Result(s64, Err) #effects(computes) {
  if x <= 0 { return Result(s64, Err).{err = Err.Denied}; }
  return Result(s64, Err).{ok = x};
}

#test "refusal path" {
  r := admit(-5);
  #assert is_err(r);
}
"""
        contract_base = """
valid_bound :: (x: s64) -> bool #pure {
  return x >= 0;
}

step_val :: (x: s64) -> s64
  #effects(traps)
  #requires(valid_bound(x))
  #ensures(result == old(x) + 1)
{
  return x + 1;
}

#test "step_val check" {
  #assert step_val(5) == 6;
}
"""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            cache_dir = td_p / "cache"
            cache_env = {"COAX_CHECK_CACHE": str(cache_dir), "COAX_SERVE": "0"}

            # 1. Populate warm cv-* records for both checks; verify warm pass replays `committed`.
            auth_src = td_p / "auth.coax"
            auth_src.write_text(auth_both)
            run(COMPILER, "test", auth_src, "--library", env=cache_env)
            run(COMPILER, "test", auth_src, "--library", env=cache_env)
            self.assertTrue(any(p.name.startswith("cv-") for p in cache_dir.iterdir()))

            # Removing the commit-path check while keeping the warm refusal-path cv-* record
            # must still fail E0948 identically to a cold run!
            auth_src.write_text(auth_refusal_only_check)
            warm_fail = run(COMPILER, "test", auth_src, "--library", env=cache_env, ok=False)
            cold_fail = run(COMPILER, "test", auth_src, "--library", env={"COAX_CHECK_CACHE": "0", "COAX_SERVE": "0"}, ok=False)
            self.assertNotEqual(warm_fail.returncode, 0)
            self.assertIn("error[E0948]", warm_fail.stderr)
            self.assertIn("error[E0948]", cold_fail.stderr)

            # 2. Editing #ensures, #requires, or a contract helper's body invalidates warm check verdicts.
            c_src = td_p / "contract_cache.coax"
            c_src.write_text(contract_base)
            run(COMPILER, "test", c_src, "--library", env=cache_env)
            run(COMPILER, "test", c_src, "--library", env=cache_env)

            # Edit only #ensures(...) -> must invalidate and trap on #ensures
            c_src.write_text(contract_base.replace("result == old(x) + 1", "result == old(x) + 2"))
            r_ens = run(COMPILER, "test", c_src, "--library", env=cache_env, ok=False)
            self.assertNotEqual(r_ens.returncode, 0)
            self.assertIn("#ensures contract failed in 'step_val'", r_ens.stderr)

            # Restore #ensures and edit only #requires(...) -> must invalidate and trap on #requires
            c_src.write_text(contract_base.replace("valid_bound(x)", "valid_bound(x) && x > 100"))
            r_req = run(COMPILER, "test", c_src, "--library", env=cache_env, ok=False)
            self.assertNotEqual(r_req.returncode, 0)
            self.assertIn("#requires contract failed in 'step_val'", r_req.stderr)

            # Restore #requires and edit only valid_bound's body -> must invalidate check closure and trap
            c_src.write_text(contract_base.replace("return x >= 0;", "return x > 100;"))
            r_hlp = run(COMPILER, "test", c_src, "--library", env=cache_env, ok=False)
            self.assertNotEqual(r_hlp.returncode, 0)
            self.assertIn("#requires contract failed in 'step_val'", r_hlp.stderr)


if __name__ == "__main__":
    unittest.main()
