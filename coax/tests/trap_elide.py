#!/usr/bin/env python3
# Firm reason: 2 (test harness: verifies C11/Metal/CUDA proved trap elision, E0920-E0922 contracts, N0501-N0502 notes, and COAX_NO_TRAP_ELIDE=1 differential equivalence)
"""Comprehensive regression and differential suite for Issue #26:
  1. Relational interval & affine-bound proved trap elision across C11, Apple Metal 4, and CUDA
     (slice/array indexing, sub-slicing, checked + / - / * / unary -, / and %, << and >>, narrowing casts),
     while keeping 100% of unproved traps active!
  2. `#no_traps` procedure contract (`E0920`) and `--notes` (`N0501` trap-elided, `N0502` trap-retained).
  3. `#decreases(expr, ...)` termination measures (`E0921`) on `while` loops (including `continue`)
     and recursive/mutually-recursive procedures, with evaluator + native-checks + debug/release parity.
  4. `#total` procedure contract (`E0922`) composing `#no_traps` + bounded/measured termination +
     confined `#effects(computes, reads, writes)` + `#stack_bound(bytes)`.
  5. Differential oracle (`COAX_NO_TRAP_ELIDE=1` vs default) across execution, `#forall` checks,
     and `coax mutate` mutant kills.
"""

from pathlib import Path
import json
import os
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
COAX = Path(os.environ.get("COAX_TEST_COMPILER", os.environ.get("COAX", ROOT / "coax/bin/coax"))).resolve()


def run_coax(args, *, env=None, timeout=90):
    run_env = {
        **os.environ,
        "COAX_JOBS_QUIET": "1",
        "COAX_SERVE": "0",
        "ASAN_OPTIONS": "detect_leaks=0:halt_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    }
    if env is not None:
        run_env.update(env)
    return subprocess.run(
        [str(COAX), *[str(a) for a in args]],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=run_env,
    )


def extract_c_func(c_src: str, substr: str) -> str:
    pattern = re.compile(rf"[^{{;\n]*\b{re.escape(substr)}\s*\([^{{;]*\{{", re.MULTILINE)
    m = pattern.search(c_src)
    if not m:
        raise AssertionError(f"function matching {substr!r} not found in generated output")
    start = m.start()
    depth = 0
    for idx in range(m.end() - 1, len(c_src)):
        ch = c_src[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return c_src[start : idx + 1]
    raise AssertionError(f"unterminated function {substr!r}")


class TrapElideAndTotalityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="coax-trap-elide-")
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name).resolve()

    def write(self, name: str, content: str) -> Path:
        p = self.work / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
        return p

    def test_explain_error_codes(self):
        for code, needle in (
            ("E0920", "#no_traps"),
            ("E0921", "#decreases"),
            ("E0922", "#total"),
        ):
            r = run_coax(["explain", code])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(code, r.stdout)
            self.assertIn(needle, r.stdout)

    def test_c11_metal_and_cuda_proved_elision_vs_retained_traps(self):
        c11_src = self.write(
            "elide_c11.coax",
            """#import "Basic";
WireErr :: enum u8 { Truncated; BadMatch; }

decode_varint :: (buf: [] const u8) -> Result(u64, WireErr)
  #effects(computes, reads)
  #no_traps
  #export_c
{
  if buf.count == 0 { return Result(u64, WireErr).{err = WireErr.Truncated}; }
  return Result(u64, WireErr).{ok = cast(u64) (buf[0] & 0x7f)};
}

lz_match_eq :: (src: [] const u8, pos: int, dist: int, length: int) -> bool
  #effects(computes, reads)
  #no_traps
  #export_c
{
  if dist < 1 || dist > 255 || dist > pos { return false; }
  if length < 3 || length > 130 || pos > src.count || length > src.count - pos { return false; }
  for k: 0..<length {
    if src[pos + k] != src[pos - dist + k] { return false; }
  }
  sub := src[pos..<pos + length];
  return sub.count == length;
}

arith_ops_proved :: (x: u8, y: u8, sh: int) -> int
  #requires(sh >= 0 && sh < 8)
  #effects(computes)
  #no_traps
  #export_c
{
  a := cast(int) x;
  b := cast(int) y + 1;
  prod := a * b;
  quot := prod / b;
  rem := prod % b;
  shifted := (quot << 3) >> sh;
  neg := -a;
  narrow := cast(u8) (x & 15);
  return shifted + rem + neg + cast(int) narrow;
}

unproved_probe :: (buf: [] const u8, i: int, d: int) -> int #effects(reads, traps) #export_c {
  return cast(int) buf[i] / d;
}
""",
        )
        for extra_flags in ([], ["--release"]):
            c_elided = run_coax(["c", c11_src, "--library", *extra_flags])
            self.assertEqual(c_elided.returncode, 0, c_elided.stderr)

            for fn_name in ("decode_varint", "lz_match_eq", "arith_ops_proved"):
                body = extract_c_func(c_elided.stdout, fn_name)
                # Strip the entry #requires boundary check line on arith_ops_proved before checking body traps:
                body_no_req = "\n".join(
                    ln for ln in body.splitlines() if "#requires contract failed" not in ln
                )
                for helper in (
                    "coax_index(",
                    "coax_byte(",
                    "coax_elem_",
                    "coax_reslice_",
                    "coax_mkview_",
                    "coax_add_",
                    "coax_sub_",
                    "coax_mul_",
                    "coax_neg_",
                    "coax_div_",
                    "coax_mod_",
                    "coax_shl_",
                    "coax_shr_",
                    "coax_cast_",
                    "coax_trap(",
                ):
                    self.assertNotIn(helper, body_no_req, f"{fn_name} ({extra_flags}) retained {helper}:\n{body}")

        unproved_body = extract_c_func(c_elided.stdout, "unproved_probe")
        self.assertTrue("coax_index(" in unproved_body or "coax_elem_" in unproved_body, unproved_body)
        self.assertIn("coax_div_", unproved_body)

        # With COAX_NO_TRAP_ELIDE=1 (checked mode), runtime helpers return in proved functions too!
        c_unelided = run_coax(["c", c11_src, "--library"], env={"COAX_NO_TRAP_ELIDE": "1"})
        self.assertEqual(c_unelided.returncode, 0, c_unelided.stderr)
        lz_unelided = extract_c_func(c_unelided.stdout, "lz_match_eq")
        self.assertIn("coax_elem_", lz_unelided)
        self.assertIn("coax_reslice_", lz_unelided)
        self.assertIn("coax_add_", lz_unelided)

        # GPU Metal 4 and CUDA kernels: proved bounds/arithmetic emit zero coax_index/coax_add!
        gpu_src = self.write(
            "elide_gpu.coax",
            """proved_gpu :: (item: int, out: [] f32, inp: [] f32) #export_c #effects(all) {
  if item < 0 || item >= out.count || item >= inp.count { return; }
  acc := (item & 7) + 3;
  if item < inp.count - 3 {
    out[item] = inp[item + 3] + cast(f32) acc;
  }
}

unproved_gpu :: (item: int, out: [] f32, inp: [] f32) #export_c #effects(all) {
  out[item] = inp[item + 1];
}
""",
        )
        for backend in ("cuda", "metal-compute"):
            with self.subTest(backend=backend):
                g_res = run_coax([backend, gpu_src])
                self.assertEqual(g_res.returncode, 0, g_res.stderr)
                p_body = extract_c_func(g_res.stdout, "coax_k_proved_gpu")
                for helper in ("coax_index", "coax_elem", "coax_add_"):
                    self.assertNotIn(helper, p_body, f"{backend} retained {helper} in coax_k_proved_gpu:\n{p_body}")
                u_body = extract_c_func(g_res.stdout, "coax_k_unproved_gpu")
                self.assertTrue("coax_index" in u_body or "coax_elem" in u_body, u_body)
                self.assertIn("coax_add_", u_body)

        # SPIR-V and WGSL shader backends accept #no_traps proved procedures cleanly!
        wgsl_src = self.write(
            "elide_wgsl.coax",
            """shade_mix :: (x: f32, k: u32) -> f32 #effects(computes) #no_traps {
  if k >= 8 { return x; }
  shifted: u32 = (cast(u32) 1) << k;
  return x * cast(f32) shifted;
}
""",
        )
        w_res = run_coax(["wgsl", wgsl_src, "--functions", "shade_mix"])
        self.assertEqual(w_res.returncode, 0, w_res.stderr)
        self.assertIn("fn shade_mix(", w_res.stdout)

        spirv_src = self.write(
            "elide_spirv.coax",
            """shade_fill :: (x: f32, y: f32) -> f32 #effects(computes) #no_traps {
  return x * 0.5 + y * 0.5;
}
""",
        )
        spv_out = self.work / "shade_fill.spv"
        s_res = run_coax(["spirv", spirv_src, "--fill", "shade_fill,shade_fill,shade_fill,shade_fill", "-o", spv_out])
        self.assertEqual(s_res.returncode, 0, s_res.stderr)
        self.assertGreater(spv_out.stat().st_size, 16)

    def test_no_traps_rejections_and_notes_n0501_n0502(self):
        bad_cases = [
            (
                "unguarded_idx.coax",
                "f :: (buf: [] const u8, i: int) -> u8 #effects(reads) #no_traps { return buf[i]; }\n",
                "index bounds trap",
            ),
            (
                "unproved_ovf.coax",
                "f :: (a: s64, b: s64) -> s64 #effects(computes) #no_traps { return a + b; }\n",
                "overflow trap",
            ),
            (
                "unproved_div.coax",
                "f :: (a: s64, b: s64) -> s64 #effects(computes) #no_traps { return a / b; }\n",
                "division/modulo",
            ),
            (
                "unproved_shift.coax",
                "f :: (a: u64, sh: int) -> u64 #effects(computes) #no_traps { return a << sh; }\n",
                "shift",
            ),
            (
                "unproved_cast.coax",
                "f :: (a: int) -> u8 #effects(computes) #no_traps { return cast(u8) a; }\n",
                "integer cast range trap",
            ),
            (
                "unproved_assert.coax",
                "f :: (a: int) #effects(computes) #no_traps { #assert a > 0; }\n",
                "#assert trap",
            ),
            (
                "non_no_traps_callee.coax",
                "helper :: (x: int) -> int { return x + 1; }\nf :: (x: int) -> int #no_traps { return helper(x); }\n",
                "non-#no_traps procedure 'helper'",
            ),
            (
                "unproved_callee_requires.coax",
                "helper :: (x: int) -> int #requires(x >= 0 && x < 100) #effects(computes) #no_traps { return x + 1; }\n"
                "f :: (x: int) -> int #effects(computes) #no_traps { return helper(x); }\n",
                "#requires precondition",
            ),
        ]
        for fname, code, msg in bad_cases:
            with self.subTest(case=fname):
                p = self.write(fname, code)
                r = run_coax(["check", p])
                self.assertNotEqual(r.returncode, 0, f"{fname} unexpectedly compiled!")
                self.assertIn("error[E0920]", r.stderr)
                self.assertIn(msg, r.stderr)

        # --notes N0501 (trap-elided) and N0502 (trap-retained)
        notes_src = self.write(
            "trap_notes.coax",
            """hot_scan :: (buf: [] const u8, stride: int) -> int #effects(reads, traps) #export_c {
  acc: int = 0;
  for i: 0..<buf.count {
    acc += cast(int) buf[i * stride];
  }
  return acc;
}
""",
        )
        rn = run_coax(["c", notes_src, "--library", "--release", "--notes", "--json"])
        self.assertEqual(rn.returncode, 0, rn.stderr)
        recs = [json.loads(ln) for ln in rn.stderr.splitlines() if ln.strip()]
        codes = {r["code"] for r in recs if r.get("kind") == "note"}
        self.assertIn("N0502", codes, recs)

        pure_elide = self.write(
            "pure_elide_notes.coax",
            """scan_bytes :: (buf: [] const u8) -> u64 #effects(computes, reads, writes) #no_traps #export_c {
  acc: u64 = 0;
  for i: 0..<buf.count {
    acc = add_sat(acc, cast(u64) buf[i]);
  }
  return acc;
}
""",
        )
        rp = run_coax(["c", pure_elide, "--library", "--release", "--notes", "--json"])
        self.assertEqual(rp.returncode, 0, rp.stderr)
        precs = [json.loads(ln) for ln in rp.stderr.splitlines() if ln.strip()]
        n501 = [r for r in precs if r.get("code") == "N0501" and r.get("proc") == "scan_bytes"]
        n502 = [r for r in precs if r.get("code") == "N0502" and r.get("proc") == "scan_bytes"]
        self.assertEqual(len(n501), 1, precs)
        self.assertEqual(len(n502), 0, precs)
        self.assertIn("statically proved and elided", n501[0]["reason"])

    def test_decreases_while_continue_lexicographic_recursion_and_e0921(self):
        ok_src = self.write(
            "decreases_ok.coax",
            """#import "Basic";

while_with_continue :: (n: int) -> int #requires(n >= 0 && n <= 1000) #effects(computes, reads, writes) #no_traps {
  i := 0;
  acc := 0;
  while i < n #decreases(n - i) {
    if (i & 1) == 0 {
      i += 1;
      continue;
    }
    acc = add_sat(acc, 1);
    i += 1;
  }
  return acc;
}

lex_grid :: (rows: int, cols: int) -> int
  #requires(rows >= 0 && rows <= 20 && cols >= 1 && cols <= 20)
{
  r := rows;
  c := 0;
  steps := 0;
  while r > 0 || c > 0 #decreases(r, c) {
    steps = add_sat(steps, 1);
    if c > 0 {
      c -= 1;
    } else {
      r -= 1;
      c = cols - 1;
    }
  }
  return steps;
}

rec_gcd :: (a: u64, b: u64) -> u64 #decreases(b) {
  if b == 0 { return a; }
  return rec_gcd(b, a % b);
}

#test "while decreases with continue and lexicographic tuple" {
  #assert while_with_continue(10) == 5;
  #assert lex_grid(3, 4) == 12;
  #assert rec_gcd(48, 18) == 6;
}

#forall "decreases parity across evaluator and native checks" n: 0..<12, b: 1..<9 {
  #assert while_with_continue(n) == n / 2;
  #assert rec_gcd(cast(u64) (n * b), cast(u64) b) == cast(u64) b;
}

main :: () {
  print("% % %\\n", while_with_continue(10), lex_grid(3, 4), rec_gcd(1071, 462));
}
""",
        )
        t_cmp = run_coax(["test", ok_src], env={"COAX_NATIVE_CHECKS": "compare"})
        self.assertEqual(t_cmp.returncode, 0, t_cmp.stdout + t_cmp.stderr)
        for mode in ([], ["--release"]):
            rr = run_coax(["run", ok_src, *mode])
            self.assertEqual((rr.returncode, rr.stdout), (0, "5 12 21\n"), rr.stderr)

        # Runtime trap when dynamic #decreases fails to decrease or goes negative!
        dyn_trap = self.write(
            "decreases_runtime_trap.coax",
            """#import "Basic";
bad_step :: (n: int, delta: int) -> int {
  x := n;
  while x > 0 #decreases(x) {
    x = x - delta;
  }
  return x;
}
main :: () {
  print("%\\n", bad_step(5, 0));
}
""",
        )
        rt = run_coax(["run", dyn_trap, "--release"])
        self.assertNotEqual(rt.returncode, 0)
        self.assertIn("decreases measure did not decrease", rt.stdout + rt.stderr)

        # Static E0921 rejections
        e921_cases = [
            (
                "const_dec.coax",
                "f :: (n: int) -> int { i := 0; while i < n #decreases(5) { i += 1; } return i; }\n",
            ),
            (
                "neg_dec.coax",
                "f :: (n: int) -> int { i := 0; while i < n #decreases(-1) { i += 1; } return i; }\n",
            ),
            (
                "increasing_dec.coax",
                "f :: (n: int) -> int { i := 0; while i < n #decreases(i) { i += 1; } return i; }\n",
            ),
            (
                "rec_stagnant.coax",
                "f :: (n: int) -> int #decreases(n) { if n <= 0 { return 0; } return f(n); }\n",
            ),
            (
                "impure_dec.coax",
                "bump :: (s: [] int) -> int #effects(reads, writes, traps) { s[0] += 1; return s[0]; }\n"
                "f :: (s: [] int) { while s.count > 0 #decreases(bump(s)) { break; } }\n",
            ),
        ]
        for fname, src in e921_cases:
            with self.subTest(case=fname):
                p = self.write(fname, src)
                rc = run_coax(["check", p])
                self.assertNotEqual(rc.returncode, 0, f"{fname} should fail with E0921!")
                self.assertIn("error[E0921]", rc.stderr)

    def test_total_four_pillars_and_e0922(self):
        good_total = self.write(
            "total_ok.coax",
            """#import "Basic";
WireErr :: enum u8 { Truncated; Overflow; }

decode_leb128_bounded :: (buf: [] const u8) -> Result(u64, WireErr)
  #effects(computes, reads)
  #total
  #stack_bound(1024)
  #export_c
{
  if buf.count == 0 { return Result(u64, WireErr).{err = WireErr.Truncated}; }
  limit := ifx buf.count < 9 then buf.count else 9;
  acc: u64 = 0;
  i := 0;
  while i < limit #decreases(limit - i) {
    b := buf[i];
    shift := i * 7;
    acc = acc | ((cast(u64) (b & 0x7f)) << shift);
    if (b & 0x80) == 0 {
      return Result(u64, WireErr).{ok = acc};
    }
    i += 1;
  }
  return Result(u64, WireErr).{err = WireErr.Overflow};
}

main :: () {
  sample := [2] u8.[0xac, 0x02];
  r := decode_leb128_bounded(sample[..]);
  switch r {
    case ok(v) { print("%\\n", v); }
    case err(e) { _ = e; print("err\\n"); }
  }
}
""",
        )
        # `coax build` enforces stack_bound_verify + all 4 #total pillars!
        exe = self.work / "total_ok_bin"
        b = run_coax(["build", good_total, "-o", exe, "--release"])
        self.assertEqual(b.returncode, 0, b.stderr)
        ex_run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15)
        self.assertEqual((ex_run.returncode, ex_run.stdout), (0, "300\n"))

        e922_cases = [
            (
                "missing_stack_bound.coax",
                "f :: (x: u32) -> u64 #effects(computes) #total { return cast(u64) x; }\n",
                "E0922",
            ),
            (
                "unbounded_while.coax",
                "f :: (n: int) -> int #effects(computes) #total #stack_bound(512) {\n"
                "  i := 0; while i < n { i = add_sat(i, 1); } return i;\n}\n",
                "E0922",
            ),
            (
                "disallowed_io_effect.coax",
                '#import "Basic";\nf :: () #effects(io) #total #stack_bound(512) { print("hi\\n"); }\n',
                "E0922",
            ),
            (
                "disallowed_traps_decl.coax",
                "f :: (x: u32) -> u64 #effects(computes, traps) #total #stack_bound(512) { return cast(u64) x; }\n",
                "E0922",
            ),
            (
                "recursive_total.coax",
                "f :: (n: u32) -> u32 #effects(computes) #decreases(n) #total #stack_bound(512) {\n"
                "  if n == 0 { return 0; } return f(n - 1);\n}\n",
                "E0922",
            ),
        ]
        for fname, src, code in e922_cases:
            with self.subTest(case=fname):
                p = self.write(fname, src)
                rc = run_coax(["check", p])
                self.assertNotEqual(rc.returncode, 0, f"{fname} should fail!")
                self.assertIn(f"error[{code}]", rc.stderr)

    def test_differential_oracle_elided_vs_no_trap_elide_and_mutation_kills(self):
        oracle_src = self.write(
            "diff_oracle.coax",
            """#authority;

checksum_window :: (src: [] const u8, start: int, length: int) -> Result(u64, u8)
  #effects(computes, reads, writes)
  #no_traps
  #requires(start >= 0 && length >= 0)
  #ensures(is_err(result) || (start <= src.count && length <= src.count - start))
{
  if start > src.count || length > src.count - start {
    return Result(u64, u8).{err = 1};
  }
  sub := src[start..<start + length];
  acc: u64 = 0;
  for i: 0..<sub.count {
    acc = add_sat(acc, (cast(u64) sub[i]) * (cast(u64) (i & 7) + 1));
  }
  return Result(u64, u8).{ok = acc};
}

#test "checksum_window commits and rejects out-of-range spans" {
  data := [6] u8.[10, 20, 30, 40, 50, 60];
  ok_r := checksum_window(data[..], 1, 4);
  #assert (ok_r or_else 999999) == 20 * 1 + 30 * 2 + 40 * 3 + 50 * 4;
  bad1 := checksum_window(data[..], 7, 0);
  bad2 := checksum_window(data[..], 4, 3);
  switch bad1 { case ok(_) { #assert false; } case err(e) { #assert e == 1; } }
  switch bad2 { case ok(_) { #assert false; } case err(e) { #assert e == 1; } }
}

#forall "differential window equivalence" s: 0..<6, l: 0..<6, b0: 0..<8, b1: 0..<8, b2: 0..<8, b3: 0..<8 {
  arr := [4] u8.[cast(u8) b0, cast(u8) b1, cast(u8) b2, cast(u8) b3];
  r := checksum_window(arr[..], s, l);
  if s + l <= 4 {
    #assert is_ok(r);
  } else {
    #assert is_err(r);
  }
}
""",
        )
        t_def = run_coax(["test", oracle_src], env={"COAX_NATIVE_CHECKS": "1"})
        t_off = run_coax(["test", oracle_src], env={"COAX_NATIVE_CHECKS": "1", "COAX_NO_TRAP_ELIDE": "1"})
        self.assertEqual(t_def.returncode, 0, t_def.stdout + t_def.stderr)
        self.assertEqual(t_off.returncode, 0, t_off.stdout + t_off.stderr)

        m_def = run_coax(["mutate", oracle_src, "--native", "--jobs", "4"])
        m_off = run_coax(["mutate", oracle_src, "--native", "--jobs", "4"], env={"COAX_NO_TRAP_ELIDE": "1"})
        self.assertEqual(m_def.returncode, 0, m_def.stdout + m_def.stderr)
        self.assertEqual(m_off.returncode, 0, m_off.stdout + m_off.stderr)
        self.assertEqual(m_def.stdout, m_off.stdout)

        # Also verify an unproved runtime trap still traps identically in default vs COAX_NO_TRAP_ELIDE=1!
        trap_prog = self.write(
            "unproved_trap_diff.coax",
            """probe :: (s: [] const u8, idx: int) -> u8 {
  if s.count == 0 { return 0; }
  _ = s[0];
  return s[idx];
}
main :: () {
  a := [2] u8.[9, 8];
  _ = probe(a[..], 5);
}
""",
        )
        r_def = run_coax(["run", trap_prog, "--release"])
        r_off = run_coax(["run", trap_prog, "--release"], env={"COAX_NO_TRAP_ELIDE": "1"})
        self.assertNotEqual(r_def.returncode, 0)
        self.assertNotEqual(r_off.returncode, 0)
        self.assertIn("index out of bounds", r_def.stdout + r_def.stderr)
        self.assertIn("index out of bounds", r_off.stdout + r_off.stderr)


if __name__ == "__main__":
    unittest.main()
