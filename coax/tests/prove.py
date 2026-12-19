#!/usr/bin/env python3
# Firm reason: 2 (independent CLI, counterexample-execution, latency, cache-invalidation, and trap-elision oracle for #prove and loop #invariant; no product implementation)
"""Verify single-language #prove symbolic verification, inductive loop #invariant(...) (E0934-E0937), concrete counterexample #test synthesis, coax.prove-verdict.v1 caching, lz_gatekeeper.coax, and endpoint_ledger.coax (#29)."""
import json
import os
from pathlib import Path
import re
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
    return proc.returncode, proc.stdout, proc.stderr, out


class ProveTests(unittest.TestCase):
    def test_explain_error_codes(self):
        for code, needle in [
            ("E0934", "#prove"),
            ("E0935", "#invariant"),
            ("E0936", "counterexample"),
            ("E0937", "--prove-steps"),
        ]:
            _, stdout, _, _ = run("explain", code)
            self.assertIn(code, stdout)
            self.assertIn(needle, stdout)

    def test_e0934_declaration_and_loop_invariant_refusals(self):
        cases = [
            (
                "dup_prove.coax",
                """
f :: (x: int) -> int #effects(computes) #prove #prove { return x; }
main :: () {}
""",
            ),
            (
                "foreign_prove.coax",
                """
ext :: (x: s32) -> s32 #foreign #effects(foreign) #prove;
main :: () {}
""",
            ),
            (
                "io_prove.coax",
                """
loud :: (x: int) -> int #effects(io) #prove {
  print("%\\n", x);
  return x;
}
main :: () {}
""",
            ),
            (
                "non_bool_loop_inv.coax",
                """
f :: (n: int) -> int #effects(computes, traps) {
  i := 0;
  while i < n #invariant(i + 1) { i += 1; }
  return i;
}
main :: () {}
""",
            ),
            (
                "impure_loop_inv.coax",
                """
bump :: (a: [] int) -> bool #effects(reads, writes, traps) {
  a[0] = 1;
  return true;
}
f :: (a: [] int) #effects(reads, writes, traps) {
  for k: 0..<a.count #invariant(bump(a)) {}
}
main :: () {}
""",
            ),
            (
                "old_in_loop_inv.coax",
                """
f :: (x: int) -> int #effects(computes, traps) {
  i := 0;
  while i < x #invariant(i >= old(x)) { i += 1; }
  return i;
}
main :: () {}
""",
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for name, src in cases:
                p = Path(tmp) / name
                p.write_text(src)
                _, _, _, out = run("check", str(p), ok=False)
                self.assertIn("E0934", out, msg=f"case {name}:\n{out}")

    def test_universal_bitvector_identities_find_byte_and_trap_elision(self):
        src = """
xor_roundtrip :: (x: u64, k: u64) -> u64
  #effects(computes)
  #no_traps
  #prove
  #ensures(result == x)
{
  return (x ^ k) ^ k;
}

clear_lowest_bit :: (x: u64) -> u64
  #effects(computes)
  #no_traps
  #prove
  #ensures(result <= x)
  #ensures(x == 0 || (x & (x - 1)) == result)
{
  if x == 0 { return 0; }
  return x & (x - 1);
}

zigzag8_roundtrip :: (x: s8) -> s8
  #effects(computes)
  #no_traps
  #prove
  #ensures(result == x)
{
  ux := cast,trunc(u8) x;
  sign := cast,trunc(u8) (x >> 7);
  z := (ux << 1) ^ sign;
  neg: u8 = ifx (z & 1) != 0 then 0xff else 0;
  return cast,trunc(s8) ((z >> 1) ^ neg);
}

de_morgan64 :: (x: u64, y: u64) -> bool
  #effects(computes)
  #prove
  #ensures(result)
{
  all_ones: u64 = 0xffffffffffffffff;
  return ((x & y) ^ all_ones) == ((x ^ all_ones) | (y ^ all_ones));
}

find_byte :: (items: [] const u8, needle: u8) -> int?
  #effects(computes, reads)
  #no_traps
  #prove
  #ensures(result == null || (result! >= 0 && result! < items.count && items[result!] == needle))
{
  i := 0;
  while i < items.count
    #invariant(i >= 0 && i <= items.count)
    #decreases(items.count - i)
  {
    if items[i] == needle { return some(i); }
    i += 1;
  }
  return null;
}

#test "runtime sanity for find_byte and zigzag" {
  buf := [4] u8.[10, 42, 99, 42];
  hit := find_byte(buf[..], 42);
  #assert hit != null && hit! == 1;
  #assert find_byte(buf[..], 7) == null;
  #assert zigzag8_roundtrip(-128) == -128;
  #assert zigzag8_roundtrip(127) == 127;
  #assert de_morgan64(0x123456789abcdef0, 0xfedcba9876543210);
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bv_and_loops.coax"
            p.write_text(src)
            _, stdout, _, _ = run("prove", str(p), "--library", "--json", "--no-check-cache")
            data = json.loads(stdout.strip())
            self.assertEqual(data["schema"], "coax.prove.v1")
            self.assertTrue(data["ok"])
            names = [r["name"] for r in data["procedures"]]
            self.assertEqual(
                names,
                ["xor_roundtrip", "clear_lowest_bit", "zigzag8_roundtrip", "de_morgan64", "find_byte"],
            )
            run("test", str(p), "--library")
            _, c_out, _, _ = run("c", str(p), "--library")
            self.assertIn("coax_p_find_byte", c_out)
            fn_body = c_out.split("coax_p_find_byte", 1)[1]
            self.assertNotIn("loop #invariant failed", fn_body)
            self.assertNotIn("coax_add_64", fn_body)

    def _extract_reproducer_snippet(self, diag_text: str) -> str:
        m = re.search(r'(#test "counterexample: [^"]+" \{.*?\n\s*\})', diag_text, flags=re.S)
        self.assertIsNotNone(m, msg=f"missing #test reproducer in diagnostic:\n{diag_text}")
        raw = m.group(1)
        lines = [re.sub(r"^    ", "", ln) for ln in raw.splitlines()]
        return "\n".join(lines) + "\n"

    def test_counterexample_synthesis_and_executable_reproducer(self):
        cases = [
            (
                "off_by_one",
                "E0936",
                """
bad_scan :: (items: [] const u8, needle: u8) -> int?
  #effects(computes, reads, traps)
  #prove
  #requires(items.count <= 64)
{
  i := 0;
  while i <= items.count
    #invariant(i >= 0 && i <= items.count + 1)
    #decreases(items.count + 1 - i)
  {
    if items[i] == needle { return some(i); }
    i += 1;
  }
  return null;
}
""",
            ),
            (
                "high_bit_overflow",
                "E0936",
                """
bad_add :: (a: s64, b: s64) -> s64
  #effects(computes, traps)
  #prove
  #requires(a >= 0 && b >= 0)
  #ensures(result >= a)
{
  return a + b;
}
""",
            ),
            (
                "broken_loop_invariant",
                "E0935",
                """
bad_inv :: (n: int) -> int
  #effects(computes, traps)
  #prove
  #requires(n >= 1 && n <= 8)
{
  i := 0;
  while i < n
    #invariant(i >= 0 && i < n)
    #decreases(n - i)
  {
    i += 1;
  }
  return i;
}
""",
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for name, expected_code, src in cases:
                p = Path(tmp) / f"{name}.coax"
                p.write_text(src)
                _, _, _, out = run("prove", str(p), "--library", ok=False)
                self.assertIn(expected_code, out, msg=f"{name}:\n{out}")
                self.assertIn("counterexample:", out, msg=f"{name}:\n{out}")
                snippet = self._extract_reproducer_snippet(out)
                # Strip `#prove` so `coax test` executes the emitted concrete `#test` reproducer directly
                # and verify the synthesized counterexample genuinely fails at runtime!
                exec_src = src.replace("  #prove\n", "") + "\n" + snippet
                p_exec = Path(tmp) / f"{name}_repro.coax"
                p_exec.write_text(exec_src)
                _, _, _, test_out = run("test", str(p_exec), "--library", ok=False)
                self.assertIn("FAIL", test_out, msg=f"emitted reproducer did not fail for {name}:\n{snippet}\n{test_out}")

    def test_e0937_honest_refusal_never_downgrades(self):
        with tempfile.TemporaryDirectory() as tmp:
            p_fp = Path(tmp) / "fp_refuse.coax"
            p_fp.write_text(
                """
scale :: (x: f64) -> f64 #effects(computes) #prove {
  return x * 2.0;
}
"""
            )
            _, _, _, out_fp = run("prove", str(p_fp), "--library", ok=False)
            self.assertIn("E0937", out_fp)

            p_budget = Path(tmp) / "budget_refuse.coax"
            p_budget.write_text(
                """
mix64 :: (x: u64, y: u64) -> u64
  #effects(computes)
  #prove
  #ensures(result == ((x ^ y) ^ y))
{
  a := x ^ y;
  return a ^ y;
}
"""
            )
            # Force bitblaster/CDCL on a non-trivial equivalence with a tiny 1-step budget:
            p_budget2 = Path(tmp) / "budget_refuse2.coax"
            p_budget2.write_text(
                """
de_morgan :: (x: u64, y: u64) -> bool
  #effects(computes)
  #prove
  #ensures(result)
{
  all_ones: u64 = 0xffffffffffffffff;
  return ((x & y) ^ all_ones) == ((x ^ all_ones) | (y ^ all_ones));
}
"""
            )
            _, _, _, out_b = run("prove", str(p_budget2), "--library", "--prove-steps", "1", ok=False)
            self.assertIn("E0937", out_b)

    def test_lz_gatekeeper_and_endpoint_ledger_latency_and_cache_invalidation(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            cache_dir.mkdir()
            env = {"COAX_CHECK_CACHE": str(cache_dir)}

            for rel in ["coax/lib/encoding/lz_gatekeeper.coax", "coax/lib/state/endpoint_ledger.coax"]:
                t_cold = Path(tmp) / (Path(rel).stem + "_cold.json")
                _, s_cold, _, _ = run("prove", rel, "--library", "--json", "--timings", str(t_cold), extra_env=env)
                d_cold = json.loads(s_cold.strip())
                self.assertTrue(d_cold["ok"], msg=s_cold)
                self.assertTrue(all(not r["cached"] for r in d_cold["procedures"]))
                cold_secs = json.loads(t_cold.read_text())["seconds"]
                self.assertLess(cold_secs["prove"], 0.200, msg=f"cold prove >= 200ms on {rel}: {cold_secs}")

                best_warm = 1.0
                for _ in range(3):
                    t_warm = Path(tmp) / (Path(rel).stem + "_warm.json")
                    _, s_warm, _, _ = run("prove", rel, "--library", "--json", "--timings", str(t_warm), extra_env=env)
                    d_warm = json.loads(s_warm.strip())
                    self.assertTrue(d_warm["ok"], msg=s_warm)
                    self.assertTrue(all(r["cached"] for r in d_warm["procedures"]))
                    warm_secs = json.loads(t_warm.read_text())["seconds"]
                    best_warm = min(best_warm, warm_secs["prove"])
                    if best_warm < 0.005:
                        break
                self.assertLess(best_warm, 0.005, msg=f"warm prove >= 5ms on {rel}: {warm_secs}")
                run("c", rel, "--library", "--release", extra_env=env)

            # Verify cache invalidation when callee #ensures or struct #invariant changes:
            mod_file = Path(tmp) / "inv_cache.coax"
            base_src = """
Box :: struct {
  val: s64;
  #invariant(self.val >= 0);
}

helper :: (b: Box) -> s64
  #effects(computes)
  #ensures(result >= 0)
{
  return b.val;
}

caller :: (b: Box) -> s64
  #effects(computes, traps)
  #prove
  #ensures(result >= 0)
{
  return helper(b);
}
"""
            mod_file.write_text(base_src)
            _, s1, _, _ = run("prove", str(mod_file), "--library", "--json", extra_env=env)
            self.assertFalse(json.loads(s1.strip())["procedures"][0]["cached"])
            _, s2, _, _ = run("prove", str(mod_file), "--library", "--json", extra_env=env)
            self.assertTrue(json.loads(s2.strip())["procedures"][0]["cached"])

            # Weakening callee #ensures must invalidate the cached verdict and fail #prove!
            weakened_callee = base_src.replace("#ensures(result >= 0)\n{\n  return b.val;", "#ensures(result >= -5)\n{\n  return b.val;")
            mod_file.write_text(weakened_callee)
            _, _, _, out_weak = run("prove", str(mod_file), "--library", extra_env=env, ok=False)
            self.assertIn("E0936", out_weak)

            # Restoring callee #ensures and strengthening struct #invariant must also invalidate cache key:
            strengthened_struct = base_src.replace("#invariant(self.val >= 0);", "#invariant(self.val >= 1);")
            mod_file.write_text(strengthened_struct)
            _, s3, _, _ = run("prove", str(mod_file), "--library", "--json", extra_env=env)
            self.assertFalse(json.loads(s3.strip())["procedures"][0]["cached"])


if __name__ == "__main__":
    unittest.main()
