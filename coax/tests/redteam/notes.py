#!/usr/bin/env python3
# Firm reason: 2 (test harness: verifies --notes human/JSONL optimization and lowering fallback diagnostics and E0112 explain output)
"""Regression suite for `--notes` optimization/lowering fallback diagnostics (#24).

Covers:
  - `coax explain E0112` and `coax explain E0105`
  - `N0101`..`N0104` (`native-checks` fallback to evaluator: `#run` in check,
    `> 64` `#forall` bindings, non-evaluable `#forall` bounds, single-check threshold,
    plus warm check-cache invariance)
  - `N0201` (`versioned-for` loop bounds hoisting fallback on CPU/CUDA/Metal)
  - `N0202` (`restrict` omitted on potentially aliasing writable slice parameters)
  - `N0203` (`narrow-index` 64-bit device loop/index fallback past `NARROW_BOUND`)
  - `N0204` (`metal-extents` dynamic `dextents` fallback on Metal 4 tensor ops)
  - `N0301` (`transaction` before-image capture local/byte/dynamic-view report)
  - `N0401` (`ref-of-run` compile-time `#run` delegation to `#ref_of` scalar twin)
  - Byte-for-byte identical generated code on `stdout`, identical exit status, and
    `coax serve` cache isolation between `--notes` and non-`--notes` requests.
"""
from pathlib import Path
import json
import os
import subprocess
import tempfile
import unittest

COAX_DIR = Path(__file__).resolve().parents[2]
COAX = Path(os.environ.get("COAX_TEST_COMPILER", os.environ.get("COAX", COAX_DIR / "bin/coax"))).resolve()
APPLE_COAX = (COAX_DIR / "lib/compute/apple.coax").resolve()


def run_coax(args, *, env=None, timeout=60):
    base_env = {**os.environ, "COAX_JOBS_QUIET": "1", "COAX_SERVE": "0"}
    if env:
        base_env.update(env)
    return subprocess.run([str(COAX), *[str(a) for a in args]], capture_output=True, text=True, env=base_env, timeout=timeout)


def parse_json_notes(stderr: str):
    notes = []
    for line in stderr.splitlines():
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        if obj.get("kind") == "note":
            notes.append(obj)
    return notes


class OptimizationNotesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="coax-notes-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()

    def write(self, name: str, text: str) -> Path:
        p = self.base / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return p

    def test_explain_e0112_and_e0105(self):
        e112 = run_coax(["explain", "E0112"])
        self.assertEqual(e112.returncode, 0, e112.stderr)
        self.assertIn("E0112: bidirectional Unicode control character in source", e112.stdout)
        self.assertIn("U+202A", e112.stdout)
        self.assertIn("\\x..", e112.stdout)

        e105 = run_coax(["explain", "E0105"])
        self.assertEqual(e105.returncode, 0, e105.stderr)
        self.assertIn("\\xHH", e105.stdout)

    def test_native_checks_fallback_notes_and_warm_cache(self):
        cache_dir = self.base / "check-cache"
        cache_dir.mkdir()
        env = {"COAX_CHECK_CACHE": str(cache_dir)}
        # Clear any ambient COAX_NATIVE_CHECKS override so single-check threshold (N0104) is exercised.
        clean_env = {k: v for k, v in os.environ.items() if k not in ("COAX_NATIVE_CHECKS", "COAX_NATIVE_CHECKS_MIN")}
        clean_env.update({"COAX_JOBS_QUIET": "1", "COAX_SERVE": "0", "COAX_CHECK_CACHE": str(cache_dir)})

        # 1. N0104: single eligible check stays in evaluator below threshold (2).
        solo = self.write("solo.coax", 'add1 :: (x: int) -> int { return x + 1; }\n#test "solo check" { #assert add1(2) == 3; }\n')
        plain_solo = subprocess.run([str(COAX), "test", str(solo)], capture_output=True, text=True, env=clean_env, timeout=60)
        self.assertEqual(plain_solo.returncode, 0, plain_solo.stderr)
        self.assertNotIn("note[native-checks]", plain_solo.stderr)

        # Warm-cache run with --notes still reports N0104 deterministically!
        noted_solo = subprocess.run([str(COAX), "test", str(solo), "--notes"], capture_output=True, text=True, env=clean_env, timeout=60)
        self.assertEqual((noted_solo.returncode, noted_solo.stdout), (plain_solo.returncode, plain_solo.stdout))
        self.assertIn("note[native-checks] (N0104)", noted_solo.stderr)
        self.assertIn("solo check", noted_solo.stderr)

        json_solo = subprocess.run([str(COAX), "test", str(solo), "--notes", "--json"], capture_output=True, text=True, env=clean_env, timeout=60)
        self.assertEqual(json_solo.returncode, 0)
        recs = parse_json_notes(json_solo.stderr)
        self.assertEqual([r["code"] for r in recs], ["N0104"])
        self.assertEqual(recs[0]["pass"], "native-checks")
        self.assertEqual(recs[0]["proc"], "solo check")
        self.assertEqual(Path(recs[0]["file"]).resolve(), solo)
        self.assertEqual(recs[0]["line"], 2)

        # 2. N0101 (#ref_of with struct return falls back to evaluator) and N0102 (> 64 #forall bindings).
        bindings_65 = ", ".join(f"b{i}: 0..<1" for i in range(65))
        mixed = self.write(
            "mixed_checks.coax",
            "Pair :: struct { a: int; b: int; }\n"
            "pair_ref :: (x: int) -> Pair { return Pair.{a = x, b = x + 1}; }\n"
            "pair_fast :: (x: int) -> Pair #ref_of(pair_ref) { return Pair.{a = x, b = x + 1}; }\n"
            "sq :: (x: int) -> int { return x * x; }\n"
            '#test "fast a" { #assert sq(3) == 9; }\n'
            '#test "fast b" { #assert sq(4) == 16; }\n'
            '#test "agg ref_of" { p := pair_fast(5); #assert p.a == 5 && p.b == 6; }\n'
            f'#forall "wide bindings" {bindings_65} {{ #assert b0 == 0; }}\n',
        )
        res_mixed = run_coax(["test", mixed, "--notes", "--json"], env=env)
        self.assertEqual(res_mixed.returncode, 0, res_mixed.stdout + res_mixed.stderr)
        codes = {(r["proc"], r["code"]) for r in parse_json_notes(res_mixed.stderr)}
        self.assertIn(("agg ref_of", "N0101"), codes)
        self.assertIn(("wide bindings", "N0102"), codes)
        self.assertNotIn(("fast a", "N0101"), codes)
        self.assertNotIn(("fast b", "N0101"), codes)

        # 3. N0103: non-natively-evaluable #forall domain (range exceeding finite-domain cardinality cap).
        bad_dom = self.write(
            "bad_domain.coax",
            '#test "ok 1" { #assert 1 == 1; }\n'
            '#test "ok 2" { #assert 2 == 2; }\n'
            '#forall "oversized range" x: 0..<5000000000 { #assert x >= 0; }\n',
        )
        res_dom = run_coax(["test", bad_dom, "--notes", "--json"], env=env)
        self.assertNotEqual(res_dom.returncode, 0)
        dom_notes = [r for r in parse_json_notes(res_dom.stderr) if r["code"] == "N0103"]
        self.assertEqual(len(dom_notes), 1, res_dom.stderr)
        self.assertEqual(dom_notes[0]["proc"], "oversized range")

    def test_cpu_release_build_c_check_and_serve_notes(self):
        src = self.write(
            "cpu_notes.coax",
            '#import "Basic";\n'
            "RefTwin :: (x: int) -> int { return x + 10; }\n"
            "FastTwin :: (x: int) -> int #ref_of(RefTwin) { return x + 10; }\n"
            "BOOT :: #run FastTwin(5);\n"
            "mix_slices :: (dst: [] int, src: [] int, n: int) #effects(reads, writes, traps) {\n"
            "  for i: 0..<n { dst[i] = src[i]; }\n"
            "  for j: 0..<n { dst[j & 1] = 7; }\n"
            "}\n"
            "tx_work :: (buf: [] int, delta: int) -> int? #effects(reads, writes, traps) {\n"
            "  local_pair := [2] int.[7, 8];\n"
            "  #transaction {\n"
            "    local_pair[0] = 9;\n"
            "    buf[0] = local_pair[0] + delta;\n"
            "  }\n"
            "  return some(buf[0]);\n"
            "}\n"
            "main :: () {\n"
            "  a := [4] int.[1, 2, 3, 4];\n"
            "  b := [4] int.[5, 6, 7, 8];\n"
            "  mix_slices(a[..], b[..], 2);\n"
            "  _ = tx_work(a[..], BOOT) or_else 0;\n"
            '  print("%\\n", a[0]);\n'
            "}\n",
        )

        # `coax c --release` vs `coax c --release --notes`: identical C stdout and exit code!
        c_plain = run_coax(["c", src, "--release"])
        c_notes = run_coax(["c", src, "--release", "--notes"])
        c_json = run_coax(["c", src, "--release", "--notes", "--json"])
        self.assertEqual(c_plain.returncode, 0, c_plain.stderr)
        self.assertEqual(c_notes.returncode, 0, c_notes.stderr)
        self.assertEqual(c_json.returncode, 0, c_json.stderr)
        self.assertEqual(c_plain.stdout, c_notes.stdout)
        self.assertEqual(c_plain.stdout, c_json.stdout)
        self.assertEqual(c_plain.stderr, "")

        for expected_fragment in ("note[ref-of-run] (N0401)", "note[restrict] (N0202)", "note[versioned-for] (N0201)", "note[transaction] (N0301)"):
            self.assertIn(expected_fragment, c_notes.stderr)

        notes = parse_json_notes(c_json.stderr)
        by_code = {r["code"]: r for r in notes}
        self.assertTrue({"N0201", "N0202", "N0301", "N0401"}.issubset(by_code.keys()), notes)
        # Clean affine loop at line 6 must NOT trigger N0201; only non-affine j*j loop at line 7!
        vfor_lines = [r["line"] for r in notes if r["code"] == "N0201"]
        self.assertEqual(vfor_lines, [7], notes)
        self.assertIn("dynamic view backing buffer", by_code["N0301"]["reason"])
        self.assertIn("RefTwin", by_code["N0401"]["reason"])

        # `coax check --release --notes` emits notes on stderr with empty stdout.
        chk = run_coax(["check", src, "--release", "--notes", "--json"])
        self.assertEqual((chk.returncode, chk.stdout), (0, ""), chk.stderr)
        chk_codes = {r["code"] for r in parse_json_notes(chk.stderr)}
        self.assertTrue({"N0201", "N0202", "N0301", "N0401"}.issubset(chk_codes), chk_codes)

        # `coax build --release --notes` produces a working executable and emits notes.
        exe_plain = self.base / "app_plain"
        exe_notes = self.base / "app_notes"
        b_plain = run_coax(["build", src, "-o", exe_plain, "--release"])
        b_notes = run_coax(["build", src, "-o", exe_notes, "--release", "--notes"])
        self.assertEqual((b_plain.returncode, b_notes.returncode), (0, 0))
        self.assertIn("note[versioned-for] (N0201)", b_notes.stderr)
        out_plain = subprocess.run([str(exe_plain)], capture_output=True, text=True, timeout=15)
        out_notes = subprocess.run([str(exe_notes)], capture_output=True, text=True, timeout=15)
        self.assertEqual((out_plain.returncode, out_plain.stdout), (0, "24\n"))
        self.assertEqual((out_notes.returncode, out_notes.stdout), (0, "24\n"))

        # `coax serve` cache isolation: non-`--notes` and `--notes` never cross-pollute stderr!
        serve_dir = self.base / "serve-dir"
        serve_dir.mkdir()
        serve_env = {"COAX_SERVE": "1", "COAX_SERVE_DIR": str(serve_dir)}
        self.addCleanup(lambda: run_coax(["serve", "stop"], env=serve_env))
        run_coax(["serve", "start"], env=serve_env)
        s1 = run_coax(["c", src, "--release"], env=serve_env)
        s2 = run_coax(["c", src, "--release", "--notes"], env=serve_env)
        s3 = run_coax(["c", src, "--release"], env=serve_env)
        s4 = run_coax(["c", src, "--release", "--notes"], env=serve_env)
        self.assertEqual(s1.stderr, "")
        self.assertEqual(s3.stderr, "")
        self.assertIn("note[versioned-for] (N0201)", s2.stderr)
        self.assertEqual(s2.stderr, s4.stderr)
        self.assertEqual(s1.stdout, s2.stdout)

    def test_gpu_cuda_and_metal_compute_notes(self):
        gpu_src = self.write(
            "gpu_kernels.coax",
            "clean_kern :: (item: int, out: [] f32) #export_c #effects(all) {\n"
            "  out[item] = 1.0f32;\n"
            "}\n"
            "fallback_kern :: (item: int, n: int, out: [] f32, x: [] f32) #export_c #effects(all) {\n"
            "  for k: 0..<(n * 8) {\n"
            "    out[k] = x[k];\n"
            "  }\n"
            "  for j: 0..<8 {\n"
            "    out[j & 3] = 2.0f32;\n"
            "  }\n"
            "}\n",
        )
        for backend in ("cuda", "metal-compute"):
            with self.subTest(backend=backend):
                plain = run_coax([backend, gpu_src, "--release"])
                noted = run_coax([backend, gpu_src, "--release", "--notes"])
                noted_json = run_coax([backend, gpu_src, "--release", "--notes", "--json"])
                self.assertEqual(plain.returncode, 0, plain.stderr)
                self.assertEqual(noted.returncode, 0, noted.stderr)
                self.assertEqual(plain.stdout, noted.stdout)
                self.assertEqual(plain.stdout, noted_json.stdout)
                recs = parse_json_notes(noted_json.stderr)
                codes_by_proc = {(r["proc"], r["code"]) for r in recs}
                # clean_kern has 1 view and fits 32-bit NARROW_BOUND -> 0 notes!
                self.assertFalse(any(r["proc"] == "clean_kern" for r in recs), recs)
                self.assertIn(("fallback_kern", "N0201"), codes_by_proc)
                self.assertIn(("fallback_kern", "N0202"), codes_by_proc)
                self.assertIn(("fallback_kern", "N0203"), codes_by_proc)
                # Read-only view `x` is promoted to const __restrict__, so N0202 names `out`, not `x`!
                restrict_reasons = [r["reason"] for r in recs if r["code"] == "N0202"]
                self.assertTrue(any("'out'" in msg for msg in restrict_reasons), restrict_reasons)
                self.assertFalse(any("'x'" in msg for msg in restrict_reasons), restrict_reasons)

        # Metal 4 tensor extents note (N0204): compare static extents tile vs dynamic dextents tile.
        apple_rel = os.path.relpath(APPLE_COAX, self.base).replace("\\", "/")
        metal_tensor = self.write(
            "metal_extents.coax",
            f'#load "{apple_rel}";\n'
            "static_i8_i4 :: (item: int, wq: [] u8, wd: [] u16, wm: [] u16, xq: [] s8, xd: [] u16, xs: [] f32, out: [] f32) #export_c #effects(all) {\n"
            "  for thread: 0..<128 { _ = thread; }\n"
            "  _ = item;\n"
            "  am_matmul_i8_i4_gk32(128, 16, 64, 64, 32, 16, 0, 0, wq, wd, wm, xq, xd, xs, 0, out);\n"
            "}\n"
            "dynamic_bf16 :: (item: int, rows: int, cols: int, tokens: int, w: [] u32, x: [] f32, out: [] f32) #export_c #effects(all) {\n"
            "  for thread: 0..<128 { _ = thread; }\n"
            "  _ = item;\n"
            "  am_matmul_bf16(128, 16, 32, rows, cols, tokens, 0, 0, w, x, out);\n"
            "}\n",
        )
        mc_plain = run_coax(["metal-compute", metal_tensor, "--release"])
        mc_notes = run_coax(["metal-compute", metal_tensor, "--release", "--notes", "--json"])
        self.assertEqual(mc_plain.returncode, 0, mc_plain.stderr)
        self.assertEqual(mc_notes.returncode, 0, mc_notes.stderr)
        self.assertEqual(mc_plain.stdout, mc_notes.stdout)
        ext_notes = [r for r in parse_json_notes(mc_notes.stderr) if r["code"] == "N0204"]
        self.assertEqual([r["proc"] for r in ext_notes], ["dynamic_bf16"], ext_notes)


if __name__ == "__main__":
    unittest.main()
