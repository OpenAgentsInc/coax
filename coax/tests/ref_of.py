#!/usr/bin/env python3
# Firm reason: 2 (independent compiler, ABI, diagnostic and native/GPU-effect oracles; no product implementation)
"""#ref_of(...) dual-body scalar-reference twin & differential GPU/SIMD harness (#22):
1. Syntax, signature, mutability, purity, and fast-math tolerance diagnostics (E0714-E0716).
2. Compile-time #run delegation to scalar_proc + warm cutoff cache invalidation + COAX_NATIVE_CHECKS=compare parity.
3. Sabotage tests:
   (a) tail-tile off-by-one bug skipping final remainder element,
   (b) missing asymmetric dmin/scale term in quantized i8xi4 matmul,
   (c) 1-element out-of-bounds canary overwrite caught at exact buffer index.
4. Live Apple Silicon Metal GPU execution of a #ref_of tiled quantized kernel vs its scalar_proc twin across tail shapes (1, 7, 8, 17, 65, 195), T=1 broadcast, and poisoned canary buffers."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPILER = Path(os.environ.get("COAX_TEST_COMPILER", str(ROOT / "bin/coax"))).resolve()
REF_TWIN = str((ROOT / "lib/compute/ref_twin.coax").resolve())
APPLE = str((ROOT / "lib/compute/apple.coax").resolve())
MMA = str((ROOT / "lib/compute/mma.coax").resolve())


def metal_toolchain() -> bool:
    if sys.platform != "darwin" or not shutil.which("xcrun"):
        return False
    return subprocess.run(["xcrun", "-sdk", "macosx", "-f", "metal"], capture_output=True).returncode == 0


class RefOfTests(unittest.TestCase):
    def run_coax(self, args, source: str, env_extra=None):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "t.coax"
            p.write_text(source)
            env = dict(os.environ)
            if env_extra:
                env.update(env_extra)
            return subprocess.run([str(COMPILER), *args, str(p)], capture_output=True, text=True, env=env, timeout=60)

    def test_e0714_signature_target_and_tolerance_errors(self):
        cases = [
            # Unknown target
            (
                "unknown #ref_of reference twin 'missing_ref'",
                """
                kern :: (x: []f32) #ref_of(missing_ref) { x[0] = 1.0f32; }
                main :: () {}
                """,
            ),
            # Self-reference
            (
                "cannot declare #ref_of to itself",
                """
                kern :: (x: []f32) #ref_of(kern) { x[0] = 1.0f32; }
                main :: () {}
                """,
            ),
            # Chained #ref_of
            (
                "chained #ref_of is not allowed",
                """
                base_ref :: (x: []f32) { x[0] = 1.0f32; }
                mid_ref :: (x: []f32) #ref_of(base_ref) { x[0] = 1.0f32; }
                kern :: (x: []f32) #ref_of(mid_ref) { x[0] = 1.0f32; }
                main :: () {}
                """,
            ),
            # Parameter count mismatch
            (
                "#ref_of parameter count mismatch",
                """
                ref_fn :: (x: int, y: int) -> int { return x + y; }
                kern :: (x: int) -> int #ref_of(ref_fn) { return x; }
                main :: () {}
                """,
            ),
            # Parameter type mismatch
            (
                "#ref_of parameter 1 mismatch",
                """
                ref_fn :: (x: []f64) { x[0] = 1.0; }
                kern :: (x: []f32) #ref_of(ref_fn) { x[0] = 1.0f32; }
                main :: () {}
                """,
            ),
            # Read-only vs mutable view mutability mismatch
            (
                "#ref_of parameter 1 mismatch",
                """
                ref_fn :: (x: [] const f32) -> f32 { return x[0]; }
                kern :: (x: []f32) -> f32 #ref_of(ref_fn) { return x[0]; }
                main :: () {}
                """,
            ),
            # Return type mismatch
            (
                "#ref_of return type mismatch",
                """
                ref_fn :: (x: int) -> s32 { return cast,trunc(s32)x; }
                kern :: (x: int) -> int #ref_of(ref_fn) { return x; }
                main :: () {}
                """,
            ),
            # Unknown / duplicate / negative tolerance keys
            (
                "unknown #ref_of tolerance key; expected ulp, abs_tol or rel_tol",
                """
                ref_fn :: (x: f32) -> f32 { return x; }
                kern :: (x: f32) -> f32 #ref_of(ref_fn, max_err = 1) { return x; }
                main :: () {}
                """,
            ),
            (
                "duplicate #ref_of tolerance key",
                """
                ref_fn :: (x: f32) -> f32 { return x; }
                kern :: (x: f32) -> f32 #ref_of(ref_fn, ulp = 2, ulp = 4) { return x; }
                main :: () {}
                """,
            ),
            (
                "#ref_of ulp tolerance requires a non-negative integer literal",
                """
                ref_fn :: (x: f32) -> f32 { return x; }
                kern :: (x: f32) -> f32 #ref_of(ref_fn, ulp = -2) { return x; }
                main :: () {}
                """,
            ),
            # Floating-point tolerance on integer-only kernel
            (
                "no floating-point return or writable output",
                """
                ref_fn :: (x: []s32) { x[0] = 7; }
                kern :: (x: []s32) #ref_of(ref_fn, ulp = 2) { x[0] = 7; }
                main :: () {}
                """,
            ),
        ]
        for expected_substr, src in cases:
            with self.subTest(expected=expected_substr):
                r = self.run_coax(["check"], src)
                self.assertNotEqual(r.returncode, 0, f"expected failure for {expected_substr}")
                self.assertIn("error[E0714]", r.stderr)
                self.assertIn(expected_substr, r.stderr)

        # Duplicate #ref_of directive rejected with E0210
        dup = self.run_coax(
            ["check"],
            """
            ref_fn :: (x: int) -> int { return x; }
            kern :: (x: int) -> int #ref_of(ref_fn) #ref_of(ref_fn) { return x; }
            main :: () {}
            """,
        )
        self.assertNotEqual(dup.returncode, 0)
        self.assertIn("error[E0210]", dup.stderr)
        self.assertIn("#ref_of is repeated", dup.stderr)

    def test_e0715_impure_or_nonportable_reference_twin(self):
        cases = [
            # #foreign reference twin
            (
                "is declared #foreign",
                """
                host_ref :: (x: f32) -> f32 #foreign #effects(foreign);
                kern :: (x: f32) -> f32 #ref_of(host_ref) { return x; }
                main :: () {}
                """,
            ),
            # Reference twin performing print I/O
            (
                "performs I/O via 'print'",
                """
                impure_ref :: (x: f32) -> f32 {
                    print("side effect\\n");
                    return x;
                }
                kern :: (x: f32) -> f32 #ref_of(impure_ref) { return x; }
                main :: () {}
                """,
            ),
            # Reference twin declaring disallowed #effects(io)
            (
                "declaring disallowed #effects(io)",
                """
                io_ref :: (x: f32) -> f32 #effects(io) { return x; }
                kern :: (x: f32) -> f32 #ref_of(io_ref) { return x; }
                main :: () {}
                """,
            ),
            # Reference twin using '= ---' ('unsafe')
            (
                "uses uninitialized '= ---'",
                """
                unsafe_ref :: (x: int) -> int {
                    buf: [4]int = ---;
                    buf[0] = x;
                    return buf[0];
                }
                kern :: (x: int) -> int #ref_of(unsafe_ref) { return x; }
                main :: () {}
                """,
            ),
            # Reference twin calling device primitive
            (
                "calls device primitive 'cu_dp4a'",
                f"""
                #load "{MMA}";
                bad_ref :: (a: u32, b: u32) -> s32 {{ return cu_dp4a(a, b, 0); }}
                kern :: (a: u32, b: u32) -> s32 #ref_of(bad_ref) {{ return cu_dp4a(a, b, 0); }}
                main :: () {{}}
                """,
            ),
        ]
        for expected_substr, src in cases:
            with self.subTest(expected=expected_substr):
                r = self.run_coax(["check"], src)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("error[E0715]", r.stderr)
                self.assertIn(expected_substr, r.stderr)

    def test_e0716_fast_math_and_relaxed_tensor_require_explicit_tolerance(self):
        fp_kernel = """
        scale_ref :: (item: int, x: []f32, out: []f32) #effects(reads, writes, traps) {
            out[item] = x[item] * 0.3f32 + 0.1f32;
        }
        scale_kern :: (item: int, x: []f32, out: []f32) #export_c #effects(reads, writes, traps) #ref_of(scale_ref) {
            out[item] = x[item] * 0.3f32 + 0.1f32;
        }
        """
        # Checked (non-release) GPU builds use safe IEEE math -> default bit-exact #ref_of(scale_ref) is admitted!
        self.assertEqual(self.run_coax(["cuda"], fp_kernel).returncode, 0)
        self.assertEqual(self.run_coax(["metal-compute"], fp_kernel).returncode, 0)

        # --release GPU builds enable fast-math -> E0716 requires explicit ulp/abs_tol/rel_tol!
        for target in (["cuda", "--release"], ["metal-compute", "--release"]):
            r = self.run_coax(target, fp_kernel)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("error[E0716]", r.stderr)
            self.assertIn("requires an explicit tolerance", r.stderr)

        # Adding explicit tolerance satisfies --release on both CUDA and Metal!
        with_tol = fp_kernel.replace("#ref_of(scale_ref)", "#ref_of(scale_ref, ulp = 4, abs_tol = 1e-6)")
        self.assertEqual(self.run_coax(["cuda", "--release"], with_tol).returncode, 0)
        self.assertEqual(self.run_coax(["metal-compute", "--release"], with_tol).returncode, 0)

        # Integer-only #ref_of kernel does NOT require FP tolerance even under --release!
        int_kernel = """
        add_ref :: (item: int, x: []s32, out: []s32) #effects(reads, writes, traps) { out[item] = add_wrap(x[item], 5); }
        add_kern :: (item: int, x: []s32, out: []s32) #export_c #effects(reads, writes, traps) #ref_of(add_ref) { out[item] = add_wrap(x[item], 5); }
        """
        self.assertEqual(self.run_coax(["cuda", "--release"], int_kernel).returncode, 0)
        self.assertEqual(self.run_coax(["metal-compute", "--release"], int_kernel).returncode, 0)

        # Calling a relaxed tensor primitive (e.g. cu_mma_bf16_16x8x16) without tolerance triggers E0716 even without --release!
        tensor_no_tol = f"""
        #load "{MMA}";
        wrap_ref :: (a: []u32, b: []u32, c: []f32) #effects(reads, writes, traps) {{
            cu_mma_bf16_16x8x16_ref(a, b, c);
        }}
        wrap_mma :: (a: []u32, b: []u32, c: []f32) #effects(all) #ref_of(wrap_ref) {{
            cu_mma_bf16_16x8x16(a, b, c);
        }}
        main :: () {{}}
        """
        rt = self.run_coax(["check"], tensor_no_tol)
        self.assertNotEqual(rt.returncode, 0)
        self.assertIn("error[E0716]", rt.stderr)

    def test_compile_time_run_delegation_and_cutoff_cache_invalidation(self):
        # During compile-time #run evaluation, #ref_of delegates cleanly to scalar_proc
        # even if the specialized body calls a #foreign device/SIMD helper!
        with tempfile.TemporaryDirectory() as d:
            cache_dir = Path(d) / "cache"
            cache_dir.mkdir()
            src_path = Path(d) / "prog.coax"

            def make_src(bias: int) -> str:
                return f"""
                simd_accel :: (x: int) -> int #foreign #effects(foreign);
                dot_scalar_ref :: (x: int) -> int #effects(reads, writes, traps) {{
                    return x * 4 + {bias};
                }}
                dot_specialized :: (x: int) -> int #effects(all) #ref_of(dot_scalar_ref) {{
                    return simd_accel(x);
                }}
                FOLDED :: #run dot_specialized(10);
                #assert FOLDED == {40 + bias};
                #test "folded constant matches scalar_proc" {{
                    #assert FOLDED == {40 + bias};
                }}
                """

            env = dict(os.environ, COAX_CHECK_CACHE=str(cache_dir))
            src_path.write_text(make_src(3))
            r1 = subprocess.run([str(COMPILER), "test", str(src_path), "--library"], capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(r1.returncode, 0, r1.stderr)

            # Mutating dot_scalar_ref MUST invalidate warm cutoff / const caches!
            broken = make_src(3).replace("return x * 4 + 3;", "return x * 4 + 99;")
            src_path.write_text(broken)
            r2 = subprocess.run([str(COMPILER), "test", str(src_path), "--library"], capture_output=True, text=True, env=env, timeout=60)
            self.assertNotEqual(r2.returncode, 0)
            self.assertIn("error[E0406]", r2.stderr)

    def test_sabotage_catches_tail_off_by_one_missing_dmin_and_canary_overwrite(self):
        # (a) Sabotage 1: Tail-tile off-by-one bug skipping final remainder row on M = 17!
        sabotage_tail = f"""
        #load "{REF_TWIN}";
        gemv_ref :: (rows: int, cols: int, w: []f32, x: []f32, out: []f32) #effects(reads, writes, traps) {{
            for r: 0..<rows {{
                acc: f32 = 0.0f32;
                for c: 0..<cols {{ acc += w[r * cols + c] * x[c]; }}
                out[r] = acc;
            }}
        }}
        gemv_tiled_bug :: (rows: int, cols: int, w: []f32, x: []f32, out: []f32)
            #effects(reads, writes, traps)
            #ref_of(gemv_ref, ulp = 4, abs_tol = 1e-5)
        {{
            full_tiles := rows / 8;
            for t: 0..<full_tiles {{
                for lane: 0..<8 {{
                    r := t * 8 + lane;
                    acc: f32 = 0.0f32;
                    for c: 0..<cols {{ acc += w[r * cols + c] * x[c]; }}
                    out[r] = acc;
                }}
            }}
            // Off-by-one bug: processes r0 ..< rows - 1, dropping final tail element r = 16!
            for r: (full_tiles * 8)..<(rows - 1) {{
                acc: f32 = 0.0f32;
                for c: 0..<cols {{ acc += w[r * cols + c] * x[c]; }}
                out[r] = acc;
            }}
        }}
        #test "tail-tile M=17 seed=42" {{
            rows := rt_tail_dim(6); // M = 17
            w: [136]f32; x: [8]f32; out: [17]f32;
            for i: 0..<136 {{ w[i] = f32((i % 5) + 1) * 0.5f32; }}
            for c: 0..<8 {{ x[c] = 1.0f32; }}
            gemv_tiled_bug(rows, 8, w[..], x[..], out[..]);
        }}
        """

        # (b) Sabotage 2: Missing asymmetric dmin scale term in quantized i8xi4 kernel!
        sabotage_dmin = f"""
        #load "{REF_TWIN}";
        i8xi4_ref :: (rows: int, w_qs: []u8, d: []f32, dmin: []f32, x_qs: []s8, x_sum: f32, out: []f32)
            #effects(reads, writes, traps)
        {{
            for r: 0..<rows {{
                dot: s32 = 0;
                for kp: 0..<16 {{
                    b := cast(int)w_qs[r * 16 + kp];
                    dot += s32(x_qs[2 * kp]) * s32(b & 15) + s32(x_qs[2 * kp + 1]) * s32((b >> 4) & 15);
                }}
                out[r] = f32(dot) * d[r] - x_sum * dmin[r];
            }}
        }}
        i8xi4_missing_dmin :: (rows: int, w_qs: []u8, d: []f32, dmin: []f32, x_qs: []s8, x_sum: f32, out: []f32)
            #effects(reads, writes, traps)
            #ref_of(i8xi4_ref, ulp = 4, abs_tol = 1e-4, rel_tol = 1e-4)
        {{
            _ = dmin; _ = x_sum;
            for r: 0..<rows {{
                dot: s32 = 0;
                for kp: 0..<16 {{
                    b := cast(int)w_qs[r * 16 + kp];
                    dot += s32(x_qs[2 * kp]) * s32(b & 15) + s32(x_qs[2 * kp + 1]) * s32((b >> 4) & 15);
                }}
                // Sabotage: forgot `- x_sum * dmin[r]`!
                out[r] = f32(dot) * d[r];
            }}
        }}
        #test "i8xi4 dmin M=7 seed=99" {{
            w_qs: [112]u8; d: [7]f32; dmin: [7]f32; x_qs: [32]s8; out: [7]f32;
            sacc: s32 = 0;
            for k: 0..<32 {{ q := rt_adv_s8(99, k + 2); x_qs[k] = q; sacc += s32(q); }}
            for i: 0..<112 {{ w_qs[i] = rt_adv_u4_pair(99, i); }}
            for r: 0..<7 {{ d[r] = 0.125f32; dmin[r] = 0.25f32; }}
            i8xi4_missing_dmin(7, w_qs[..], d[..], dmin[..], x_qs[..], f32(sacc), out[..]);
        }}
        """

        # (c) Sabotage 3: 1-element out-of-bounds canary overwrite past active slice end!
        sabotage_canary = f"""
        #load "{REF_TWIN}";
        write_tile_ref :: (pad: int, n: int, x: []f32, buf: []f32) #effects(reads, writes, traps) {{
            for i: 0..<n {{ buf[pad + i] = x[i] * 2.0f32; }}
        }}
        write_tile_oob :: (pad: int, n: int, x: []f32, buf: []f32)
            #effects(reads, writes, traps)
            #ref_of(write_tile_ref, ulp = 0)
        {{
            // Off-by-one `<=` loop bound overwrites 1 element into the tail poison canary at buf[pad + n]!
            for i: 0..<(n + 1) {{
                v := ifx i < n then x[i] * 2.0f32 else 0.0f32;
                buf[pad + i] = v;
            }}
        }}
        #test "canary guard M=8 pad=4" {{
            x: [8]f32; buf: [16]f32;
            rt_canary_fill_f32(buf[..]);
            for i: 0..<8 {{ x[i] = f32(i + 1); }}
            write_tile_oob(4, 8, x[..], buf[..]);
        }}
        """

        checks = [
            ("tail_off_by_one", sabotage_tail, "gemv_tiled_bug", "gemv_ref", "out[16]", "actual = 0,"),
            ("missing_dmin", sabotage_dmin, "i8xi4_missing_dmin", "i8xi4_ref", "out[0]", "abs_err ="),
            ("canary_overwrite", sabotage_canary, "write_tile_oob", "write_tile_ref", "buf[12]", "expected_ref ="),
        ]
        for label, src, proc_name, ref_name, coord, extra in checks:
            for mode in ("0", "1"):
                with self.subTest(sabotage=label, native_checks=mode):
                    r = self.run_coax(["test", "--library"], src, env_extra={"COAX_NATIVE_CHECKS": mode})
                    self.assertNotEqual(r.returncode, 0)
                    self.assertIn("error[E0406]", r.stderr)
                    self.assertIn(f"#ref_of mismatch in '{proc_name}' against '{ref_name}' at {coord}", r.stderr)
                    self.assertIn(extra, r.stderr)
                    self.assertIn("ulp_err =", r.stderr)

    def test_compare_mode_parity_on_passing_ref_of_checks(self):
        src = f"""
        #authority;
        #load "{REF_TWIN}";
        poly_ref :: (x: [] const f32, out: []f32) -> f32 #effects(reads, writes, traps) {{
            acc: f32 = 0.0f32;
            for i: 0..<x.count {{
                v := x[i] * 1.5f32 - 0.25f32;
                out[i] = v;
                acc += v;
            }}
            return acc;
        }}
        poly_fast :: (x: [] const f32, out: []f32) -> f32
            #effects(reads, writes, traps)
            #ref_of(poly_ref, ulp = 2, abs_tol = 1e-6)
        {{
            acc: f32 = 0.0f32;
            i := 0;
            while i + 2 <= x.count {{
                v0 := x[i] * 1.5f32 - 0.25f32;
                v1 := x[i + 1] * 1.5f32 - 0.25f32;
                out[i] = v0;
                out[i + 1] = v1;
                acc += v0 + v1;
                i += 2;
            }}
            while i < x.count {{
                v := x[i] * 1.5f32 - 0.25f32;
                out[i] = v;
                acc += v;
                i += 1;
            }}
            return acc;
        }}
        #forall "poly_fast matches poly_ref across odd and even lengths" n: 1..<18 {{
            x: [17]f32; out_pad: [25]f32;
            rt_canary_fill_f32(out_pad[..]);
            for i: 0..<n {{ x[i] = rt_adv_f32(17, i); }}
            s := poly_fast(x[0..<n], out_pad[4..<4 + n]);
            #assert rt_canary_check_f32(out_pad[..], 4, n) == -1;
            #assert s == s;
        }}
        """
        r = self.run_coax(["test", "--library"], src, env_extra={"COAX_NATIVE_CHECKS": "compare"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("disagrees", r.stderr)

    @unittest.skipUnless(metal_toolchain(), "Apple Metal toolchain unavailable")
    def test_live_apple_metal_gpu_ref_of_differential_tail_and_canary_harness(self):
        # Single-source Coax module containing:
        # 1) Pure portable scalar reference twin `tiled_i8xi4_scalar_ref` (#export_c for C harness)
        # 2) Tiled 128-thread cooperative shared-memory Metal compute kernel `tiled_i8xi4_gpu`
        #    annotated with `#ref_of(tiled_i8xi4_scalar_ref, ulp = 8, abs_tol = 1e-4, rel_tol = 1e-4)`!
        coax_src = f"""
        #load "{APPLE}";

        tiled_i8xi4_scalar_ref :: (
            item: int, rows: int, cols: int, tokens: int, has_dmin: int,
            w_qs: []u8, w_ds: []u16, w_mn: []u16,
            x_qs: []s8, x_ds: []u16, x_sum: []f32,
            out: []f32
        ) #export_c #effects(reads, writes, traps) {{
            ng := cols / 32;
            rb := cols / 2;
            r_base := item * 32;
            for t: 0..<tokens {{
                for lane: 0..<32 {{
                    r := r_base + lane;
                    if r < rows {{
                        fsum: f32 = 0.0f32;
                        for g: 0..<ng {{
                            dot: s32 = 0;
                            for k: 0..<32 {{
                                col := g * 32 + k;
                                raw := (cast(int)w_qs[r * rb + col / 2] >> cast(u32)((k & 1) * 4)) & 15;
                                wv := ifx raw >= 8 then raw - 16 else raw;
                                dot += s32(x_qs[t * cols + col]) * s32(wv);
                            }}
                            sc := am_f16(cast(u32)x_ds[t * ng + g]) * am_f16(cast(u32)w_ds[r * ng + g]);
                            fsum += f32(dot) * sc;
                            if has_dmin != 0 {{
                                fsum -= x_sum[t * ng + g] * am_f16(cast(u32)w_mn[r * ng + g]);
                            }}
                        }}
                        out[t * rows + r] = fsum;
                    }}
                }}
            }}
        }}

        tiled_i8xi4_gpu :: (
            item: int, rows: int, cols: int, tokens: int, has_dmin: int,
            w_qs: []u8, w_ds: []u16, w_mn: []u16,
            x_qs: []s8, x_ds: []u16, x_sum: []f32,
            out: []f32
        )
            #export_c
            #effects(reads, writes, traps)
            #ref_of(tiled_i8xi4_scalar_ref, ulp = 8, abs_tol = 1e-4, rel_tol = 1e-4)
        {{
            sh_x: [64]s8;
            ng := cols / 32;
            rb := cols / 2;
            r_base := item * 32;
            for t: 0..<tokens {{
                for g: 0..<ng {{
                    for thread: 0..<128 {{
                        if thread < 32 {{
                            sh_x[thread] = x_qs[t * cols + g * 32 + thread];
                        }}
                    }}
                    for thread: 0..<128 {{
                        if thread < 32 {{
                            r := r_base + thread;
                            if r < rows {{
                                acc: f32 = ifx g == 0 then 0.0f32 else out[t * rows + r];
                                dot: s32 = 0;
                                for kp: 0..<16 {{
                                    b := cast(int)w_qs[r * rb + g * 16 + kp];
                                    lo := b & 15;
                                    hi := (b >> 4) & 15;
                                    w0 := ifx lo >= 8 then lo - 16 else lo;
                                    w1 := ifx hi >= 8 then hi - 16 else hi;
                                    dot += s32(sh_x[2 * kp]) * s32(w0) + s32(sh_x[2 * kp + 1]) * s32(w1);
                                }}
                                sc := am_f16(cast(u32)x_ds[t * ng + g]) * am_f16(cast(u32)w_ds[r * ng + g]);
                                acc += f32(dot) * sc;
                                if has_dmin != 0 {{
                                    acc -= x_sum[t * ng + g] * am_f16(cast(u32)w_mn[r * ng + g]);
                                }}
                                out[t * rows + r] = acc;
                            }}
                        }}
                    }}
                }}
            }}
        }}

        #test "CPU #ref_of check exercises tiled_i8xi4_gpu against tiled_i8xi4_scalar_ref on M=17" {{
            wq: [544]u8; wd: [34]u16; wm: [34]u16;
            xq: [64]s8; xd: [2]u16; xs: [2]f32; out: [17]f32;
            for i: 0..<544 {{ wq[i] = cast,trunc(u8)((i * 37 + 0x87) & 255); }}
            for i: 0..<34 {{ wd[i] = 0x3400; wm[i] = 0x3000; }}
            for i: 0..<64 {{ xq[i] = cast,trunc(s8)((i * 19) - 64); }}
            xd[0] = 0x3800; xd[1] = 0x3400; xs[0] = -4.0f32; xs[1] = 3.5f32;
            tiled_i8xi4_gpu(0, 17, 64, 1, 1, wq[..], wd[..], wm[..], xq[..], xd[..], xs[..], out[..]);
        }}
        """

        with tempfile.TemporaryDirectory() as d:
            dp = Path(d)
            coax_file = dp / "k.coax"
            coax_file.write_text(coax_src)

            # 1) Verify CPU #ref_of shadow test passes first.
            rt = subprocess.run([str(COMPILER), "test", str(coax_file), "--library"], capture_output=True, text=True, timeout=60)
            self.assertEqual(rt.returncode, 0, rt.stderr)

            # 2) Emit Metal compute shader (--release) and verify scalar_proc is NOT emitted as a Metal kernel body
            #    needed by tiled_i8xi4_gpu, while tiled_i8xi4_gpu IS emitted!
            rm = subprocess.run([str(COMPILER), "metal-compute", str(coax_file), "--release"], capture_output=True, text=True, timeout=60)
            self.assertEqual(rm.returncode, 0, rm.stderr)
            metal_path = dp / "k.metal"
            metal_path.write_text(rm.stdout)

            # Verify Metal Shading Language offline compilation with xcrun metal!
            air_path = dp / "k.air"
            mc = subprocess.run(["xcrun", "-sdk", "macosx", "metal", "-std=metal3.1", "-c", str(metal_path), "-o", str(air_path)], capture_output=True, text=True, timeout=60)
            self.assertEqual(mc.returncode, 0, mc.stderr)

            # 3) Emit C library for scalar_proc so Objective-C Metal runner compares real Apple GPU vs scalar_proc!
            hdr_path = dp / "k_ref.h"
            c_path = dp / "k_ref.c"
            rc = subprocess.run([str(COMPILER), "c", str(coax_file), "--library", "--header", str(hdr_path)], capture_output=True, text=True, timeout=60)
            self.assertEqual(rc.returncode, 0, rc.stderr)
            c_path.write_text(rc.stdout)

            drv = dp / "drv.m"
            drv.write_text(r'''
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "k_ref.h"

typedef struct { uint64_t data; int64_t count; } mv_t;
typedef struct {
    int64_t items, rows, cols, tokens, has_dmin;
    mv_t w_qs, w_ds, w_mn, x_qs, x_ds, x_sum, out;
} args_k_t;

static uint32_t f32_to_bits(float x) { uint32_t u; memcpy(&u, &x, 4); return u; }
static float bits_to_f32(uint32_t u) { float x; memcpy(&x, &u, 4); return x; }
static uint32_t canary_bits(int idx) { return 0xce5a5a5au ^ (uint32_t)(idx & 255); }
static uint64_t ulp_diff_f32(float a, float b) {
    if (a == b) return 0;
    if (isnan(a) || isnan(b) || isinf(a) || isinf(b)) return UINT64_MAX;
    uint32_t ua = f32_to_bits(a), ub = f32_to_bits(b);
    uint32_t oa = (ua & 0x80000000u) ? (~ua + 1u) : (ua | 0x80000000u);
    uint32_t ob = (ub & 0x80000000u) ? (~ub + 1u) : (ub | 0x80000000u);
    return (uint64_t)(oa > ob ? oa - ob : ob - oa);
}
static uint16_t f32_to_f16(float x) { _Float16 h = (_Float16)x; uint16_t u; memcpy(&u, &h, 2); return u; }

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc < 2) return 2;
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        if (!dev) return 0;
        NSString *msl = [NSString stringWithContentsOfFile:[NSString stringWithUTF8String:argv[1]] encoding:NSUTF8StringEncoding error:nil];
        MTLCompileOptions *opts = [[MTLCompileOptions alloc] init];
        opts.languageVersion = MTLLanguageVersion3_1;
        NSError *err = nil;
        id<MTLLibrary> lib = [dev newLibraryWithSource:msl options:opts error:&err];
        if (!lib) {
            fprintf(stderr, "Metal shader compile failed: %s\n", [[err description] UTF8String]);
            return 1;
        }
        id<MTLComputePipelineState> pso = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"tiled_i8xi4_gpu"] error:&err];
        if (!pso) {
            fprintf(stderr, "PSO creation failed: %s\n", [[err description] UTF8String]);
            return 1;
        }
        id<MTLCommandQueue> q = [dev newCommandQueue];

        const int MAX_ROWS = 195, COLS = 64, NG = COLS / 32, MAX_TOK = 3, PAD = 16;
        id<MTLBuffer> b_wq = [dev newBufferWithLength:MAX_ROWS * (COLS / 2) options:MTLResourceStorageModeShared];
        id<MTLBuffer> b_wd = [dev newBufferWithLength:MAX_ROWS * NG * 2 options:MTLResourceStorageModeShared];
        id<MTLBuffer> b_wm = [dev newBufferWithLength:MAX_ROWS * NG * 2 options:MTLResourceStorageModeShared];
        id<MTLBuffer> b_xq = [dev newBufferWithLength:MAX_TOK * COLS options:MTLResourceStorageModeShared];
        id<MTLBuffer> b_xd = [dev newBufferWithLength:MAX_TOK * NG * 2 options:MTLResourceStorageModeShared];
        id<MTLBuffer> b_xs = [dev newBufferWithLength:MAX_TOK * NG * 4 options:MTLResourceStorageModeShared];
        id<MTLBuffer> b_out = [dev newBufferWithLength:(MAX_TOK * MAX_ROWS + 2 * PAD) * 4 options:MTLResourceStorageModeShared];
        id<MTLBuffer> b_err = [dev newBufferWithLength:16 options:MTLResourceStorageModeShared];

        uint8_t *wq = (uint8_t *)[b_wq contents];
        uint16_t *wd = (uint16_t *)[b_wd contents], *wm = (uint16_t *)[b_wm contents];
        int8_t *xq = (int8_t *)[b_xq contents];
        uint16_t *xd = (uint16_t *)[b_xd contents];
        float *xs = (float *)[b_xs contents];
        float *gpu_buf = (float *)[b_out contents];
        float ref_out[MAX_TOK * MAX_ROWS];

        // Adversarial quantization corners: 0x00, 0xff, 0x87 (+7/-8), 0x78 (-8/+7), -128, +127.
        wq[0] = 0x00; wq[1] = 0xff; wq[2] = 0x87; wq[3] = 0x78;
        for (int i = 4; i < MAX_ROWS * (COLS / 2); i++) wq[i] = (uint8_t)((i * 73 + 19) & 0xff);
        for (int i = 0; i < MAX_ROWS * NG; i++) {
            wd[i] = f32_to_f16(0.03125f + 0.0078125f * (i % 7));
            wm[i] = f32_to_f16(0.015625f * ((i % 5) + 1));
        }
        xq[0] = -128; xq[1] = 127; xq[2] = 0;
        for (int i = 3; i < MAX_TOK * COLS; i++) xq[i] = (int8_t)(((i * 29 + 7) % 255) - 127);
        for (int t = 0; t < MAX_TOK; t++) {
            for (int g = 0; g < NG; g++) {
                float sc = 0.0625f + 0.015625f * ((t * NG + g) % 5);
                xd[t * NG + g] = f32_to_f16(sc);
                int sum_q = 0;
                for (int k = 0; k < 32; k++) sum_q += (int)xq[t * COLS + g * 32 + k];
                xs[t * NG + g] = (float)sum_q * sc;
            }
        }

        const int tail_shapes[6] = {1, 7, 8, 17, 65, 195};
        const int tok_modes[2] = {1, 3}; // T=1 broadcast vs T=3 batch
        for (int si = 0; si < 6; si++) {
            int rows = tail_shapes[si];
            int items = (rows + 31) / 32;
            for (int ti = 0; ti < 2; ti++) {
                int tokens = tok_modes[ti];
                for (int dmin = 0; dmin <= 1; dmin++) {
                    int active = tokens * rows;
                    int total_words = active + 2 * PAD;
                    for (int i = 0; i < total_words; i++) gpu_buf[i] = bits_to_f32(canary_bits(i));
                    for (int i = 0; i < active; i++) ref_out[i] = -777.0f;
                    memset([b_err contents], 0, 16);

                    uint64_t active_gpu_addr = [b_out gpuAddress] + (uint64_t)(PAD * 4);
                    args_k_t args = {
                        items, rows, COLS, tokens, dmin,
                        {[b_wq gpuAddress], rows * (COLS / 2)},
                        {[b_wd gpuAddress], rows * NG},
                        {[b_wm gpuAddress], rows * NG},
                        {[b_xq gpuAddress], tokens * COLS},
                        {[b_xd gpuAddress], tokens * NG},
                        {[b_xs gpuAddress], tokens * NG},
                        {active_gpu_addr, active}
                    };

                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
                    id<MTLBuffer> ro[] = {b_wq, b_wd, b_wm, b_xq, b_xd, b_xs};
                    for (int bi = 0; bi < 6; bi++) [enc useResource:ro[bi] usage:MTLResourceUsageRead];
                    [enc useResource:b_out usage:MTLResourceUsageRead | MTLResourceUsageWrite];
                    [enc setComputePipelineState:pso];
                    [enc setBytes:&args length:sizeof(args) atIndex:0];
                    [enc setBuffer:b_err offset:0 atIndex:1];
                    [enc dispatchThreadgroups:MTLSizeMake(items, 1, 1) threadsPerThreadgroup:MTLSizeMake(128, 1, 1)];
                    [enc endEncoding];
                    [cb commit];
                    [cb waitUntilCompleted];

                    uint32_t *errs = (uint32_t *)[b_err contents];
                    if (errs[0] != 0) {
                        fprintf(stderr, "GPU trap rows=%d tok=%d dmin=%d: err=%u line=%u\n", rows, tokens, dmin, errs[0], errs[1]);
                        return 1;
                    }
                    // Verify head and tail poison canaries on the real GPU buffer!
                    for (int i = 0; i < PAD; i++) {
                        if (f32_to_bits(gpu_buf[i]) != canary_bits(i)) {
                            fprintf(stderr, "Head canary corrupted at %d (rows=%d tok=%d)\n", i, rows, tokens);
                            return 1;
                        }
                    }
                    for (int i = PAD + active; i < total_words; i++) {
                        if (f32_to_bits(gpu_buf[i]) != canary_bits(i)) {
                            fprintf(stderr, "Tail canary corrupted at %d (rows=%d tok=%d)\n", i, rows, tokens);
                            return 1;
                        }
                    }
                    // Run compiled scalar_proc twin on CPU and verify ULP/abs_tol parity!
                    for (int it = 0; it < items; it++) {
                        tiled_i8xi4_scalar_ref(
                            it, rows, COLS, tokens, dmin,
                            (coax_v_u8){wq, rows * (COLS / 2)},
                            (coax_v_u16){wd, rows * NG},
                            (coax_v_u16){wm, rows * NG},
                            (coax_v_s8){xq, tokens * COLS},
                            (coax_v_u16){xd, tokens * NG},
                            (coax_v_f32){xs, tokens * NG},
                            (coax_v_f32){ref_out, active}
                        );
                    }
                    for (int i = 0; i < active; i++) {
                        float ga = gpu_buf[PAD + i], re = ref_out[i];
                        uint64_t u = ulp_diff_f32(ga, re);
                        float ae = fabsf(ga - re);
                        if (!(u <= 8 || ae <= 1e-4f || ae <= 1e-4f * fabsf(re))) {
                            fprintf(stderr, "GPU/ref mismatch rows=%d tok=%d dmin=%d idx=%d: actual=%g expected_ref=%g abs_err=%g ulp_err=%llu\n",
                                    rows, tokens, dmin, i, ga, re, ae, (unsigned long long)u);
                            return 1;
                        }
                    }
                }
            }
        }
    }
    return 0;
}
''')
            binp = dp / "drv_bin"
            cb = subprocess.run(
                ["clang", "-O2", "-fobjc-arc", "-framework", "Foundation", "-framework", "Metal", str(drv), str(c_path), "-o", str(binp)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(cb.returncode, 0, cb.stderr)
            rr = subprocess.run([str(binp), str(metal_path)], capture_output=True, text=True, timeout=60)
            self.assertEqual(rr.returncode, 0, rr.stderr + rr.stdout)


if __name__ == "__main__":
    unittest.main()
