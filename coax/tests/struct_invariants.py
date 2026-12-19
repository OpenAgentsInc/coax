#!/usr/bin/env python3
# Firm reason: 2 (independent compiler diagnostic, zero-layout ABI, cutoff-cache, mutation, and native/evaluator parity oracle for struct #invariant; no product implementation)
"""Verify zero-cost struct #invariant(...) data contracts (E0930-E0931), cutoff-cache invalidation, mutation preservation, and coax/lib/state/endpoint_ledger.coax (#28)."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
COMPILER = Path(os.environ.get("COAX_TEST_COMPILER", os.environ.get("COAX_BIN", ROOT / "bin/coax")))


def run(*args, ok=True, timeout=120, extra_env=None):
    env = os.environ.copy()
    env["COAX_SERVE"] = "0"
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        [str(COMPILER), *args],
        cwd=ROOT.parent,
        env=env,
        text=True,
        capture_output=True,
        timeout=timeout,
    )
    out = proc.stdout + proc.stderr
    if ok and proc.returncode != 0:
        raise AssertionError(f"command failed ({proc.returncode}): {args}\n{out}")
    if not ok and proc.returncode == 0:
        raise AssertionError(f"command unexpectedly succeeded: {args}\n{out}")
    return proc.returncode, out


class StructInvariantTests(unittest.TestCase):
    def test_explain_error_codes(self):
        _, out30 = run("explain", "E0930")
        _, out31 = run("explain", "E0931")
        self.assertIn("E0930", out30)
        self.assertIn("#invariant", out30)
        self.assertIn("E0931", out31)
        self.assertIn("#invariant", out31)

    def test_zero_layout_and_reflection_identity(self):
        src = """
PlainAccount :: struct {
  balance_cents: s64;
  reserved_cents: s64;
  active: bool = true;
}

CheckedAccount :: struct {
  balance_cents: s64;
  reserved_cents: s64;
  active: bool = true;

  #invariant(self.balance_cents >= 0 && self.reserved_cents >= 0);
  #invariant(self.reserved_cents <= self.balance_cents);
}

#assert size_of(PlainAccount) == size_of(CheckedAccount);
#assert type_info(PlainAccount).size == type_info(CheckedAccount).size;
#assert type_info(PlainAccount).alignment == type_info(CheckedAccount).alignment;
#assert type_info(PlainAccount).field_count == type_info(CheckedAccount).field_count;
#assert field_info(PlainAccount, 0).offset == field_info(CheckedAccount, 0).offset;
#assert field_info(PlainAccount, 1).offset == field_info(CheckedAccount, 1).offset;
#assert field_info(PlainAccount, 2).offset == field_info(CheckedAccount, 2).offset;

#test "size, alignment, and field reflection match bit-for-bit" {
  a: PlainAccount;
  b: CheckedAccount;
  #assert a.active == b.active && b.balance_cents == 0 && b.reserved_cents == 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "layout.coax"
            p.write_text(src)
            run("test", str(p), extra_env={"COAX_NATIVE_CHECKS": "compare"})

    def test_e0930_rejections(self):
        cases = [
            (
                "non_bool.coax",
                """
S :: struct {
  x: int;
  #invariant(self.x + 1);
}
main :: () {}
""",
                "E0930",
            ),
            (
                "self_conflict.coax",
                """
self :: 42;
S :: struct {
  x: int;
  #invariant(self.x >= 0);
}
main :: () {}
""",
                "E0930",
            ),
            (
                "misplaced_result.coax",
                """
S :: struct {
  x: int;
  #invariant(result.x >= 0);
}
main :: () {}
""",
                "E0930",
            ),
            (
                "misplaced_old.coax",
                """
S :: struct {
  x: int;
  #invariant(old(self.x) >= 0);
}
main :: () {}
""",
                "E0930",
            ),
            (
                "uninit_var.coax",
                """
S :: struct {
  x: int;
  #invariant(self.x >= 0);
}
main :: () {
  s: S = ---;
  s.x = 1;
}
""",
                "E0930",
            ),
            (
                "impure_invariant.coax",
                """
#import "Basic";
noisy :: (x: int) -> bool #effects(io) {
  print("%\\n", x);
  return x >= 0;
}
S :: struct {
  x: int;
  #invariant(noisy(self.x));
}
main :: () {}
""",
                "E0930",
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for name, code, want in cases:
                with self.subTest(case=name):
                    p = Path(tmp) / name
                    p.write_text(code)
                    _, out = run("check", str(p), ok=False)
                    self.assertIn(want, out, out)

    def test_e0931_compile_time_default_and_run_violations(self):
        cases = [
            (
                "bad_field_default.coax",
                """
BadDefault :: struct {
  balance: s64 = -5;
  #invariant(self.balance >= 0);
}
main :: () {}
""",
            ),
            (
                "bad_zero_default_init.coax",
                """
NonZero :: struct {
  denom: int;
  #invariant(self.denom != 0);
}
main :: () {
  x: NonZero;
  _ = x;
}
""",
            ),
            (
                "bad_const_lit.coax",
                """
NonZero :: struct {
  denom: int;
  #invariant(self.denom != 0);
}
BAD :: NonZero.{ denom = 0 };
main :: () {}
""",
            ),
            (
                "bad_run_return.coax",
                """
Pair :: struct {
  lo: int;
  hi: int;
  #invariant(self.lo <= self.hi);
}
make_bad :: () -> Pair {
  p := Pair.{ lo = 1, hi = 2 };
  p.lo = 10;
  return p;
}
BAD :: #run make_bad();
main :: () {}
""",
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for name, code in cases:
                with self.subTest(case=name):
                    p = Path(tmp) / name
                    p.write_text(code)
                    _, out = run("check", str(p), ok=False)
                    self.assertIn("E0931", out, out)

    def test_generic_specialization_mid_proc_updates_and_transaction_rollback(self):
        src = """
#import "Basic";

StepErr :: enum u8 {
  Abort;
}

BoundedRange :: struct($T: ordered) {
  lo: $T;
  hi: $T;

  #invariant(self.lo <= self.hi);
}

NonZeroDenom :: struct {
  denom: s64;
  #invariant(self.denom != 0);
}

rebalance_and_rollback :: (ranges: [] BoundedRange(s64), should_abort: bool) -> Result(BoundedRange(s64), StepErr) {
  #transaction {
    // Temporarily violate lo <= hi mid-procedure before restoring or rolling back!
    ranges[0].lo = 500;
    if should_abort {
      return Result(BoundedRange(s64), StepErr).{ err = StepErr.Abort };
    }
    ranges[0].hi = 600;
  }
  return Result(BoundedRange(s64), StepErr).{ ok = ranges[0] };
}

#test "mid-procedure violations restore before return or via #transaction rollback" {
  nz := NonZeroDenom.{ denom = 7 };
  #assert nz.denom == 7;

  arr := [1] BoundedRange(s64).[BoundedRange(s64).{ lo = 10, hi = 20 }];
  r_err := rebalance_and_rollback(arr[..], true);
  #assert is_err(r_err) && arr[0].lo == 10 && arr[0].hi == 20;

  r_ok := rebalance_and_rollback(arr[..], false);
  #assert is_ok(r_ok) && arr[0].lo == 500 && arr[0].hi == 600;
}

#forall "generic BoundedRange preserves invariant across valid steps" delta: 1..<8 {
  arr := [1] BoundedRange(int).[BoundedRange(int).{ lo = 0, hi = 5 }];
  arr[0].lo = 5 + delta;
  arr[0].hi = 5 + delta * 2;
  #assert arr[0].lo <= arr[0].hi;
}

main :: () {
  arr := [1] BoundedRange(s64).[BoundedRange(s64).{ lo = 10, hi = 20 }];
  #assert is_err(rebalance_and_rollback(arr[..], true));
  res := rebalance_and_rollback(arr[..], false) or_else BoundedRange(s64).{ lo = 0, hi = 0 };
  print("%..%\\n", res.lo, res.hi);
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "flow.coax"
            p.write_text(src)
            run("test", str(p), extra_env={"COAX_NATIVE_CHECKS": "0"})
            run("test", str(p), extra_env={"COAX_NATIVE_CHECKS": "compare"})
            exe_dbg = Path(tmp) / "flow_dbg"
            exe_rel = Path(tmp) / "flow_rel"
            run("build", str(p), "-o", str(exe_dbg))
            run("build", str(p), "--release", "-o", str(exe_rel))
            for exe in (exe_dbg, exe_rel):
                res = subprocess.run([str(exe)], text=True, capture_output=True, timeout=30, check=True)
                self.assertEqual(res.stdout.strip(), "500..600")

    def test_runtime_trap_in_release_and_mutation_kills_body_violation(self):
        trap_src = """
Account :: struct {
  bal: s64;
  res: s64;
  #invariant(self.bal >= 0 && self.res >= 0 && self.res <= self.bal);
}

corrupt :: (accts: [] Account, delta: s64) {
  accts[0].res += delta;
}

main :: () {
  a := [1] Account.[Account.{ bal = 10, res = 5 }];
  corrupt(a[..], 10);
}
"""
        mut_src = """
#authority;

Counter :: struct {
  used: int;
  limit: int = 4;

  #invariant(self.used >= 0 && self.used <= self.limit);
}

step_up :: (c: Counter) -> Counter #effects(traps) {
  out := c;
  if out.used < out.limit {
    out.used += 1;
  }
  return out;
}

#forall "step_up returns a valid Counter and advances below limit" u: 0..<5 {
  c := Counter.{ used = u, limit = 4 };
  next := step_up(c);
  if u < 4 {
    #assert next.used == u + 1;
  }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp) / "trap_rel.coax"
            tp.write_text(trap_src)
            exe = Path(tmp) / "trap_rel"
            run("build", str(tp), "--release", "-o", str(exe))
            proc = subprocess.run([str(exe)], text=True, capture_output=True, timeout=30)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("struct #invariant failed", proc.stdout + proc.stderr)

            mp = Path(tmp) / "mut_inv.coax"
            mp.write_text(mut_src)
            # Notice the #forall only asserts `if u < 4 { next.used == u + 1 }`; for u == 4,
            # mutating `<` to `<=` sets `out.used = 5 > limit`, which is killed SOLELY by
            # Counter's unmutated `struct #invariant`!
            _, out = run("mutate", str(mp), "--library", "--jobs", "2")
            self.assertIn("0 survived", out, out)

    def test_cutoff_cache_invalidates_when_struct_invariant_changes(self):
        v1 = """
Box :: struct {
  x: int;
  #invariant(self.x >= 0);
}

make_zero :: () -> Box {
  return Box.{ x = 0 };
}

#test "box invariant check" {
  b := make_zero();
  #assert b.x == 0;
}
"""
        v2 = v1.replace("self.x >= 0", "self.x > 0")
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            cache_dir.mkdir()
            p = Path(tmp) / "cutoff.coax"
            p.write_text(v1)
            env = {"COAX_CACHE_DIR": str(cache_dir), "COAX_NATIVE_CHECKS": "0"}
            run("test", str(p), extra_env=env)
            p.write_text(v2)
            _, out = run("test", str(p), ok=False, extra_env=env)
            self.assertIn("struct #invariant failed", out, out)

    def test_endpoint_ledger_stdlib(self):
        ledger = ROOT / "lib/state/endpoint_ledger.coax"
        run("test", str(ledger), "--library", extra_env={"COAX_NATIVE_CHECKS": "compare"})


if __name__ == "__main__":
    unittest.main()
