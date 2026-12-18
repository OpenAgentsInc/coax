#!/usr/bin/env python3
# Firm reason: 2 (independent cache-cutoff, corruption, concurrency, and cold-equivalence oracle; no product implementation)
"""Adversarial correctness, invalidation, concurrency, and speedup tests for OpenAgentsInc/coax#20:
declaration-level interface/body hashes, library read-set early cutoff, and per-check call-closure caching."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json
import os
import shutil
import stat
import subprocess
import tempfile
import time
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
COAX_BIN = REPO_ROOT / "coax" / "bin" / "coax"


def run_coax(args, *, cwd, cache_dir, serve_dir=None, extra_env=None, timeout=90):
    env = os.environ.copy()
    if cache_dir is not None:
        env["COAX_CHECK_CACHE"] = str(cache_dir)
    if serve_dir is not None:
        env["COAX_SERVE_DIR"] = str(serve_dir)
    else:
        env["COAX_SERVE"] = "0"
    if extra_env:
        for k, v in extra_env.items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = str(v)
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(COAX_BIN), *args],
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    elapsed = time.monotonic() - t0
    return proc, elapsed


def stop_serve(serve_dir):
    if serve_dir and Path(serve_dir).exists():
        env = os.environ.copy()
        env["COAX_SERVE_DIR"] = str(serve_dir)
        subprocess.run(
            [str(COAX_BIN), "serve", "stop"],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
        )


def cache_files(cache_dir):
    p = Path(cache_dir)
    if not p.exists():
        return []
    return sorted(
        f for f in p.iterdir()
        if f.is_file() and f.name not in (".account", ".evict") and not f.name.startswith(".")
    )


class CheckCacheCutoffTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not COAX_BIN.is_file():
            raise RuntimeError(f"missing compiler binary at {COAX_BIN}")

    def test_comment_and_unreferenced_proc_cutoff(self):
        with tempfile.TemporaryDirectory(prefix="coax-cutoff-lib-") as tmp:
            root = Path(tmp)
            src = root / "src"
            cache = root / "cache"
            serve = root / "serve"
            src.mkdir()
            cache.mkdir()
            serve.mkdir()
            try:
                base_v1 = (
                    "FeeConfig :: struct {\n"
                    "    bps: int = 25;\n"
                    "}\n"
                    "BASE_CAP :: 1000;\n"
                    "compute_fee :: (amount: int, cfg: FeeConfig) -> int #effects(all) {\n"
                    "    return (amount * cfg.bps) / BASE_CAP;\n"
                    "}\n"
                    "#test \"base fee\" {\n"
                    "    cfg: FeeConfig;\n"
                    "    #assert compute_fee(400, cfg) == 10;\n"
                    "}\n"
                )
                mid_src = (
                    "#load \"base.coax\";\n"
                    "net_amount :: (gross: int) -> int #effects(all) {\n"
                    "    cfg: FeeConfig;\n"
                    "    return gross - compute_fee(gross, cfg);\n"
                    "}\n"
                    "mid_local :: (x: int) -> int #effects(all) {\n"
                    "    return x * 3 + 1;\n"
                    "}\n"
                    "#test \"mid net\" {\n"
                    "    #assert net_amount(400) == 390;\n"
                    "}\n"
                    "#forall \"mid local mono\" x: 0..<30 {\n"
                    "    #assert mid_local(x + 1) > mid_local(x);\n"
                    "}\n"
                )
                top_src = (
                    "#load \"mid.coax\";\n"
                    "main :: () {\n"
                    "    _ := net_amount(800);\n"
                    "}\n"
                    "#test \"top total\" {\n"
                    "    #assert net_amount(800) == 780;\n"
                    "}\n"
                    "#test \"top local only\" {\n"
                    "    #assert mid_local(10) == 31;\n"
                    "}\n"
                )
                (src / "base.coax").write_text(base_v1)
                (src / "mid.coax").write_text(mid_src)
                (src / "top.coax").write_text(top_src)

                # Cold check & test
                t_cold = root / "t_cold.json"
                p, _ = run_coax(["check", "top.coax", "--timings", str(t_cold)], cwd=src, cache_dir=cache, serve_dir=serve)
                self.assertEqual(p.returncode, 0, p.stderr)
                d_cold = json.loads(t_cold.read_text())
                self.assertEqual(d_cold["library_checks"]["checked"], 2)

                tt_cold = root / "tt_cold.json"
                p, _ = run_coax(["test", "top.coax", "--timings", str(tt_cold)], cwd=src, cache_dir=cache, serve_dir=serve)
                self.assertEqual(p.returncode, 0, p.stderr)
                dt_cold = json.loads(tt_cold.read_text())
                self.assertEqual(dt_cold["check_reuse"]["run"], 5)
                self.assertEqual(dt_cold["check_reuse"]["reused"], 0)

                # (a.1) Insert 30 comment/blank lines at top of base.coax shifting every line number
                comment_prefix = "".join(f"// comment line {i}\n\n" for i in range(15))
                (src / "base.coax").write_text(comment_prefix + base_v1)

                trace_file = root / "native.trace"
                tt_comm = root / "tt_comm.json"
                p, _ = run_coax(
                    ["test", "top.coax", "--timings", str(tt_comm)],
                    cwd=src,
                    cache_dir=cache,
                    serve_dir=serve,
                    extra_env={"COAX_NATIVE_CHECKS_TRACE": str(trace_file)},
                )
                self.assertEqual(p.returncode, 0, p.stderr)
                dt_comm = json.loads(tt_comm.read_text())
                self.assertEqual(dt_comm["check_reuse"]["run"], 0)
                self.assertEqual(dt_comm["check_reuse"]["reused"], 5)
                self.assertFalse(trace_file.exists(), "0 native check runs should occur on comment edit")

                t_comm = root / "t_comm.json"
                p, _ = run_coax(["check", "top.coax", "--timings", str(t_comm)], cwd=src, cache_dir=cache, serve_dir=serve)
                self.assertEqual(p.returncode, 0, p.stderr)
                d_comm = json.loads(t_comm.read_text())
                self.assertEqual(d_comm["library_checks"]["checked"], 0)
                self.assertEqual(d_comm["library_checks"]["cached"], 2)

                # (a.2) Add an unreferenced procedure in base.coax
                base_with_unused = (
                    comment_prefix
                    + base_v1
                    + "\nunreferenced_helper :: (z: int) -> int #effects(all) {\n    return z * 77 + 13;\n}\n"
                )
                (src / "base.coax").write_text(base_with_unused)

                tt_unused = root / "tt_unused.json"
                p, _ = run_coax(
                    ["test", "top.coax", "--timings", str(tt_unused)],
                    cwd=src,
                    cache_dir=cache,
                    serve_dir=serve,
                    extra_env={"COAX_NATIVE_CHECKS_TRACE": str(trace_file)},
                )
                self.assertEqual(p.returncode, 0, p.stderr)
                dt_unused = json.loads(tt_unused.read_text())
                self.assertEqual(dt_unused["check_reuse"]["run"], 0, "unreferenced proc must cause 0 check re-runs")
                self.assertEqual(dt_unused["check_reuse"]["reused"], 5)
                self.assertFalse(trace_file.exists())

                # mid.coax's standalone library check must hit coax.unit-reads.v1 without re-checking mid.coax!
                t_unused = root / "t_unused.json"
                p, _ = run_coax(["check", "top.coax", "--timings", str(t_unused)], cwd=src, cache_dir=cache, serve_dir=serve)
                self.assertEqual(p.returncode, 0, p.stderr)
                d_unused = json.loads(t_unused.read_text())
                libs_by_name = {Path(row["path"]).name: row for row in d_unused["libraries"]}
                self.assertFalse(libs_by_name["base.coax"]["cached"], "base.coax itself changed tokens")
                self.assertTrue(libs_by_name["mid.coax"]["cached"], "mid.coax must early-cutoff via coax.unit-reads.v1")

                # (a.3) Change body of compute_fee while preserving its exact signature and #effects(all) contract:
                # non-#authority `coax check` still early-cutoffs mid.coax via interface_hash, while
                # `coax test` re-runs ONLY the 3 checks reaching compute_fee and reuses the 2 mid_local checks!
                base_body_edit = base_with_unused.replace(
                    "(amount * cfg.bps) / BASE_CAP",
                    "((amount * cfg.bps) + 0) / BASE_CAP",
                )
                (src / "base.coax").write_text(base_body_edit)

                t_body = root / "t_body.json"
                p, _ = run_coax(["check", "top.coax", "--timings", str(t_body)], cwd=src, cache_dir=cache, serve_dir=serve)
                self.assertEqual(p.returncode, 0, p.stderr)
                d_body = json.loads(t_body.read_text())
                libs_body = {Path(row["path"]).name: row for row in d_body["libraries"]}
                self.assertTrue(libs_body["mid.coax"]["cached"], "interface-only read must stay warm when only callee body changed")

                tt_body = root / "tt_body.json"
                p, _ = run_coax(["test", "top.coax", "--timings", str(tt_body)], cwd=src, cache_dir=cache, serve_dir=serve)
                self.assertEqual(p.returncode, 0, p.stderr)
                dt_body = json.loads(tt_body.read_text())
                self.assertEqual(dt_body["check_reuse"]["run"], 3)
                self.assertEqual(dt_body["check_reuse"]["reused"], 2)
            finally:
                stop_serve(serve)

    def test_authority_selective_rerun_and_e0380_coverage_replay(self):
        with tempfile.TemporaryDirectory(prefix="coax-cutoff-auth-") as tmp:
            root = Path(tmp)
            src = root / "src"
            cache = root / "cache"
            src.mkdir()
            cache.mkdir()

            def make_auth_source(*, target_mul=2, extra_proc=""):
                procs = []
                checks = []
                procs.append(
                    "max_val :: (a: $T: ordered, b: $T) -> $T #pure {\n"
                    "    if a < b { return b; }\n"
                    "    return a;\n"
                    "}\n"
                )
                for idx in range(8):
                    mul = target_mul if idx == 3 else (idx + 2)
                    procs.append(
                        f"policy_{idx} :: (x: int) -> int #effects(all) {{\n"
                        f"    return max_val(x, 0) * {mul} + {idx};\n"
                        f"}}\n"
                    )
                    checks.append(
                        f"#test \"test policy_{idx}\" {{\n"
                        f"    #assert policy_{idx}(5) == {5 * mul + idx} && policy_{idx}(-2) == {idx};\n"
                        f"}}\n"
                        f"#forall \"forall policy_{idx}\" x: 0..<25 {{\n"
                        f"    #assert policy_{idx}(x) >= {idx};\n"
                        f"}}\n"
                    )
                return "#authority;\n\n" + "".join(procs) + extra_proc + "\nmain :: () {}\n\n" + "".join(checks)

            entry = src / "policy.coax"
            entry.write_text(make_auth_source(target_mul=2))

            # Cold `coax test`: 16 checks run, 0 reused
            t1 = root / "t1.json"
            p, _ = run_coax(["test", "policy.coax", "--timings", str(t1)], cwd=src, cache_dir=cache)
            self.assertEqual(p.returncode, 0, p.stderr)
            d1 = json.loads(t1.read_text())
            self.assertEqual(d1["check_reuse"]["run"], 16)
            self.assertEqual(d1["check_reuse"]["reused"], 0)

            # Warm `coax c` (#authority compile): reuses all 16 checks cleanly via cv-* verdicts!
            t2 = root / "t2.json"
            p, _ = run_coax(["c", "policy.coax", "-o", str(root / "out.c"), "--timings", str(t2)], cwd=src, cache_dir=cache)
            self.assertEqual(p.returncode, 0, p.stderr)
            d2 = json.loads(t2.read_text())
            self.assertEqual(d2["check_reuse"]["run"], 0)
            self.assertEqual(d2["check_reuse"]["reused"], 16)

            # Edit ONLY policy_3: ONLY the 2 checks reaching policy_3 re-run; the other 14 hit cache!
            entry.write_text(make_auth_source(target_mul=5))
            t3 = root / "t3.json"
            p, _ = run_coax(["test", "policy.coax", "--timings", str(t3)], cwd=src, cache_dir=cache)
            self.assertEqual(p.returncode, 0, p.stderr)
            d3 = json.loads(t3.read_text())
            self.assertEqual(d3["check_reuse"]["run"], 2)
            self.assertEqual(d3["check_reuse"]["reused"], 14)

            # Static E0380: an #authority procedure named by NO check fails in front_end
            entry.write_text(
                make_auth_source(
                    target_mul=5,
                    extra_proc="untested_policy :: (x: int) -> int #effects(all) {\n    return x + 99;\n}\n",
                )
            )
            p_warm, _ = run_coax(["test", "policy.coax"], cwd=src, cache_dir=cache)
            p_cold, _ = run_coax(["test", "policy.coax", "--no-check-cache"], cwd=src, cache_dir=cache)
            self.assertNotEqual(p_warm.returncode, 0)
            self.assertEqual(p_warm.returncode, p_cold.returncode)
            self.assertIn("E0380", p_warm.stderr)
            self.assertIn("untested_policy", p_warm.stderr)
            self.assertIn("E0380", p_cold.stderr)

            # Dynamic E0380 on warm cache: procedure IS in static call closure (`if n > 0 { ... }`)
            # so all 17 checks pass and get cached, yet warm run (reused=17, run=0) replays exact
            # entered procedures and STILL fails E0380 identically to --no-check-cache!
            dead_src = make_auth_source(
                target_mul=5,
                extra_proc=(
                    "dead_branch_proc :: (x: int) -> int #effects(all) { return x + 42; }\n"
                    "#test \"calls dead in untaken branch\" {\n"
                    "    n := 0;\n"
                    "    if n > 0 { _ := dead_branch_proc(n); }\n"
                    "    #assert n == 0;\n"
                    "}\n"
                ),
            )
            entry.write_text(dead_src)
            p_dead_1, _ = run_coax(["test", "policy.coax"], cwd=src, cache_dir=cache)
            t_dead_2 = root / "t_dead_2.json"
            p_dead_2, _ = run_coax(["test", "policy.coax", "--timings", str(t_dead_2)], cwd=src, cache_dir=cache)
            p_dead_nc, _ = run_coax(["test", "policy.coax", "--no-check-cache"], cwd=src, cache_dir=cache)
            self.assertNotEqual(p_dead_1.returncode, 0)
            self.assertEqual(p_dead_2.returncode, p_dead_nc.returncode)
            self.assertIn("E0380", p_dead_2.stderr)
            self.assertIn("dead_branch_proc", p_dead_2.stderr)
            d_dead_2 = json.loads(t_dead_2.read_text())
            self.assertEqual(d_dead_2["check_reuse"]["reused"], 17)
            self.assertEqual(d_dead_2["check_reuse"]["run"], 0)

            p_chk_warm, _ = run_coax(["check", "policy.coax"], cwd=src, cache_dir=cache)
            p_chk_cold, _ = run_coax(["check", "policy.coax", "--no-check-cache"], cwd=src, cache_dir=cache)
            self.assertEqual(p_chk_warm.returncode, p_chk_cold.returncode)
            self.assertNotEqual(p_chk_warm.returncode, 0)
            self.assertIn("E0380", p_chk_warm.stderr)
            self.assertIn("dead_branch_proc", p_chk_warm.stderr)

    def test_invalidation_matrix(self):
        with tempfile.TemporaryDirectory(prefix="coax-cutoff-inv-") as tmp:
            root = Path(tmp)
            src = root / "src"
            cache = root / "cache"
            src.mkdir()
            cache.mkdir()

            def write_prog(
                *,
                rate_helper_val=7,
                default_bias=10,
                enum_tag_val=3,
                union_type="s64",
                eff_attr="",
                ret_type="s64",
                slot_heavy=False,
            ):
                slot_body = (
                    "    arr: [2048] int;\n"
                    "    arr[0] = 1;\n"
                    "    #assert arr[0] == 1;\n"
                    if slot_heavy
                    else "    #assert true;\n"
                )
                code = (
                    f"Mode :: enum u8 {{ low = 1; high = {enum_tag_val}; }}\n"
                    f"Choice :: union {{ val: {union_type}; flag: bool; }}\n"
                    f"Bag :: struct($T, $N) {{ items: [$N] $T; count: int; }}\n"
                    f"BAG_CAP :: 4;\n"
                    f"Box :: struct {{ bias: int = {default_bias}; }}\n"
                    f"make_rate :: () -> int #effects(all) {{ return {rate_helper_val}; }}\n"
                    f"RATE :: #run make_rate();\n"
                    f"calc :: (v: int) -> {ret_type} {eff_attr} {{\n"
                    f"    b: Box;\n"
                    f"    bag: [1] Bag(int, BAG_CAP);\n"
                    f"    c := Choice.{{ val = cast({union_type}) (v + bag[0].count) }};\n"
                    f"    _ := c;\n"
                    f"    return cast({ret_type}) (v + b.bias + RATE + cast(int) Mode.high);\n"
                    f"}}\n"
                    f"#test \"matrix check\" {{\n"
                    f"    #assert calc(5) == 25;\n"
                    f"}}\n"
                    f"#test \"second check\" {{\n"
                    f"    #assert true;\n"
                    f"}}\n"
                    f"#test \"slot check\" {{\n"
                    f"{slot_body}"
                    f"}}\n"
                )
                (src / "mat.coax").write_text(code)

            write_prog()
            t0 = root / "t0.json"
            p, _ = run_coax(["test", "mat.coax", "--timings", str(t0)], cwd=src, cache_dir=cache)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(json.loads(t0.read_text())["check_reuse"]["run"], 3)

            # Warm hit baseline
            t_warm = root / "t_warm.json"
            p, _ = run_coax(["test", "mat.coax", "--timings", str(t_warm)], cwd=src, cache_dir=cache)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(json.loads(t_warm.read_text())["check_reuse"]["reused"], 3)

            # 1. Change #run helper body (RATE :: #run make_rate() text unchanged, make_rate() body changed!)
            write_prog(rate_helper_val=8)
            p, _ = run_coax(["test", "mat.coax"], cwd=src, cache_dir=cache)
            self.assertNotEqual(p.returncode, 0, "changing #run constant helper must invalidate check and fail assertion")

            # 2. Change StructDecl field default initializer
            write_prog(default_bias=11)
            p, _ = run_coax(["test", "mat.coax"], cwd=src, cache_dir=cache)
            self.assertNotEqual(p.returncode, 0, "changing struct default initializer must invalidate check")

            # 3. Change EnumDecl member value
            write_prog(enum_tag_val=4)
            p, _ = run_coax(["test", "mat.coax"], cwd=src, cache_dir=cache)
            self.assertNotEqual(p.returncode, 0, "changing enum value must invalidate check")

            # 4. Change callee signature (s64 -> s32), union layout (s64 -> s32), and #effects contract:
            # each must miss cache for the affected check while keeping unrelated checks warm!
            write_prog(ret_type="s32")
            t_sig = root / "t_sig.json"
            p, _ = run_coax(["test", "mat.coax", "--timings", str(t_sig)], cwd=src, cache_dir=cache)
            self.assertEqual(p.returncode, 0, p.stderr)
            d_sig = json.loads(t_sig.read_text())
            self.assertEqual(d_sig["check_reuse"]["run"], 1, "changing callee return type must invalidate its caller check")
            self.assertEqual(d_sig["check_reuse"]["reused"], 2)

            write_prog(ret_type="s32", union_type="s32")
            t_uni = root / "t_uni.json"
            p, _ = run_coax(["test", "mat.coax", "--timings", str(t_uni)], cwd=src, cache_dir=cache)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(json.loads(t_uni.read_text())["check_reuse"]["run"], 1, "changing union variant type must invalidate check")

            write_prog(ret_type="s32", union_type="s32", eff_attr="#effects(all)")
            t_eff = root / "t_eff.json"
            p, _ = run_coax(["test", "mat.coax", "--timings", str(t_eff)], cwd=src, cache_dir=cache)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(json.loads(t_eff.read_text())["check_reuse"]["run"], 1, "changing #effects contract must invalidate check")

            # 5. --arithmetic wrapping vs checked invalidates cache keys
            write_prog()
            t_wrap = root / "t_wrap.json"
            p, _ = run_coax(["test", "mat.coax", "--arithmetic", "wrapping", "--timings", str(t_wrap)], cwd=src, cache_dir=cache)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(json.loads(t_wrap.read_text())["check_reuse"]["run"], 3)

            # 6. --slots invalidates and enforces tighter slot budget in evaluator mode
            write_prog(slot_heavy=True)
            p_ok, _ = run_coax(
                ["test", "mat.coax"],
                cwd=src,
                cache_dir=cache,
                extra_env={"COAX_NATIVE_CHECKS": "0"},
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            p_tight, _ = run_coax(
                ["test", "mat.coax", "--slots", "128"],
                cwd=src,
                cache_dir=cache,
                extra_env={"COAX_NATIVE_CHECKS": "0"},
            )
            self.assertNotEqual(p_tight.returncode, 0, "tighter --slots must miss cache and fail E0400")
            self.assertIn("E0400", p_tight.stderr)

            # 7. #steps / --steps invalidates and enforces tighter step budget in evaluator mode
            (src / "steps.coax").write_text(
                "spin :: (n: int) -> int #effects(all) {\n"
                "    s := 0;\n"
                "    for i: 0..<n { s += i; }\n"
                "    return s;\n"
                "}\n"
                "#test \"spin test\" {\n"
                "    #assert spin(500) == 124750;\n"
                "}\n"
            )
            p_st_ok, _ = run_coax(
                ["test", "steps.coax", "--steps", "100000"],
                cwd=src,
                cache_dir=cache,
                extra_env={"COAX_NATIVE_CHECKS": "0"},
            )
            self.assertEqual(p_st_ok.returncode, 0, p_st_ok.stderr)
            p_st_low, _ = run_coax(
                ["test", "steps.coax", "--steps", "100"],
                cwd=src,
                cache_dir=cache,
                extra_env={"COAX_NATIVE_CHECKS": "0"},
            )
            self.assertNotEqual(p_st_low.returncode, 0, "smaller --steps must miss cache and fail E0400")
            self.assertIn("E0400", p_st_low.stderr)

            # 8. Changing $COAX_CC wrapper invalidates native check cache key
            write_prog()
            cc_wrap = root / "cc_wrap.sh"
            cc_wrap.write_text("#!/bin/sh\nexec cc \"$@\"\n")
            cc_wrap.chmod(cc_wrap.stat().st_mode | stat.S_IXUSR)
            t_cc = root / "t_cc.json"
            p_cc, _ = run_coax(
                ["test", "mat.coax", "--timings", str(t_cc)],
                cwd=src,
                cache_dir=cache,
                extra_env={"COAX_CC": str(cc_wrap)},
            )
            self.assertEqual(p_cc.returncode, 0, p_cc.stderr)
            self.assertEqual(json.loads(t_cc.read_text())["check_reuse"]["run"], 3)

    def test_corruption_truncation_and_concurrency(self):
        with tempfile.TemporaryDirectory(prefix="coax-cutoff-adv-") as tmp:
            root = Path(tmp)
            src = root / "src"
            cache = root / "cache"
            src.mkdir()
            cache.mkdir()

            (src / "lib.coax").write_text(
                "double_it :: (x: int) -> int #effects(all) { return x * 2; }\n"
                "#test \"lib ok\" { #assert double_it(6) == 12; }\n"
            )
            (src / "app.coax").write_text(
                "#authority;\n"
                "#load \"lib.coax\";\n"
                "quad :: (x: int) -> int #effects(all) { return double_it(double_it(x)); }\n"
                "main :: () {}\n"
                "#test \"quad ok\" { #assert quad(3) == 12; }\n"
                "#forall \"quad even\" x: 0..<20 { #assert quad(x) % 4 == 0; }\n"
            )

            p, _ = run_coax(["test", "app.coax"], cwd=src, cache_dir=cache)
            self.assertEqual(p.returncode, 0, p.stderr)
            p, _ = run_coax(["check", "app.coax"], cwd=src, cache_dir=cache)
            self.assertEqual(p.returncode, 0, p.stderr)

            files = cache_files(cache)
            self.assertTrue(any(f.name.startswith("cv-") for f in files))
            self.assertTrue(any(f.name.startswith("ud-") for f in files))

            # Also verify non-#authority standalone library read-set manifest (`ur-*`) creation
            (src / "plain_app.coax").write_text(
                "#load \"lib.coax\";\n"
                "sub :: (x: int) -> int #effects(all) { return double_it(x) - 1; }\n"
                "#test \"sub ok\" { #assert sub(4) == 7; }\n"
            )
            (src / "plain_top.coax").write_text(
                "#load \"plain_app.coax\";\n"
                "main :: () { _ := sub(4); }\n"
            )
            p, _ = run_coax(["check", "plain_top.coax"], cwd=src, cache_dir=cache)
            self.assertEqual(p.returncode, 0, p.stderr)
            files = cache_files(cache)
            self.assertTrue(any(f.name.startswith("ur-") for f in files))

            # (d.1) Truncate every cache file in half: must never crash or false-pass
            for f in files:
                raw = f.read_bytes()
                f.write_bytes(raw[: max(1, len(raw) // 2)])

            t_trunc = root / "t_trunc.json"
            p, _ = run_coax(["test", "app.coax", "--timings", str(t_trunc)], cwd=src, cache_dir=cache)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(json.loads(t_trunc.read_text())["check_reuse"]["run"], 3)

            # (d.2) Corrupt 1 byte inside cv-* records and swap keys on a FAILING check:
            # must NEVER produce a false pass!
            good_cvs = [f.read_bytes() for f in cache_files(cache) if f.name.startswith("cv-")]
            (src / "app.coax").write_text(
                "#authority;\n"
                "#load \"lib.coax\";\n"
                "quad :: (x: int) -> int #effects(all) { return double_it(double_it(x)); }\n"
                "main :: () {}\n"
                "#test \"quad broken\" { #assert quad(3) == 999; }\n"
                "#forall \"quad even\" x: 0..<20 { #assert quad(x) % 4 == 0; }\n"
            )
            for f in cache_files(cache):
                if good_cvs:
                    f.write_bytes(good_cvs[0][:-5] + b"ffff\n")
            p_fail, _ = run_coax(["test", "app.coax"], cwd=src, cache_dir=cache)
            self.assertNotEqual(p_fail.returncode, 0, "corrupted/swapped cache records must never cause a false pass")

            # Restore passing app.coax and run 8 concurrent processes hammering the same cache dir
            (src / "app.coax").write_text(
                "#authority;\n"
                "#load \"lib.coax\";\n"
                "quad :: (x: int) -> int #effects(all) { return double_it(double_it(x)); }\n"
                "main :: () {}\n"
                "#test \"quad ok\" { #assert quad(3) == 12; }\n"
                "#forall \"quad even\" x: 0..<20 { #assert quad(x) % 4 == 0; }\n"
            )
            shutil.rmtree(cache)
            cache.mkdir()

            def worker(idx):
                cmd = ["test", "app.coax"] if idx % 2 == 0 else ["check", "app.coax"]
                proc, _ = run_coax(cmd, cwd=src, cache_dir=cache)
                return proc.returncode, proc.stderr

            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(worker, range(12)))
            for rc, err in results:
                self.assertEqual(rc, 0, f"concurrent worker failed: {err}")

            leftovers = [f.name for f in cache.iterdir() if f.name.startswith(".") and f.name not in (".account", ".evict")]
            self.assertEqual(leftovers, [], f"unexpected leftover temp files: {leftovers}")
            p_acc, _ = run_coax(["check-cache", str(cache)], cwd=src, cache_dir=cache)
            self.assertEqual(p_acc.returncode, 0, p_acc.stderr)
            self.assertIn("records ", p_acc.stdout)
            self.assertNotIn("records unknown", p_acc.stdout)

    def test_no_check_cache_and_env_zero_byte_identical(self):
        with tempfile.TemporaryDirectory(prefix="coax-cutoff-nocache-") as tmp:
            root = Path(tmp)
            src = root / "src"
            empty_cache = root / "empty_cache"
            warm_cache = root / "warm_cache"
            serve = root / "serve"
            src.mkdir()
            empty_cache.mkdir()
            warm_cache.mkdir()
            serve.mkdir()
            try:
                (src / "util.coax").write_text(
                    "scale :: (x: int) -> int #effects(all) { return x * 4 + 1; }\n"
                    "#test \"util scale\" { #assert scale(5) == 21; }\n"
                )
                (src / "prog.coax").write_text(
                    "#authority;\n"
                    "#load \"util.coax\";\n"
                    "compute :: (x: int) -> int #export_c #effects(all) {\n"
                    "    return scale(x) + 10;\n"
                    "}\n"
                    "main :: () {\n"
                    "    _ := compute(2);\n"
                    "}\n"
                    "#test \"prog compute\" { #assert compute(5) == 31; }\n"
                    "#forall \"prog positive\" x: 0..<15 { #assert compute(x) > 0; }\n"
                )

                # 1. --no-check-cache and COAX_CHECK_CACHE=0 leave empty_cache completely empty!
                for args in (
                    ["test", "prog.coax", "--no-check-cache"],
                    ["check", "prog.coax", "--no-check-cache"],
                    ["c", "prog.coax", "--no-check-cache", "-o", str(root / "nc.c")],
                    ["header", "prog.coax", "--library", "--no-check-cache", "-o", str(root / "nc.h")],
                    ["build", "prog.coax", "--no-check-cache", "-o", str(root / "nc_bin")],
                ):
                    p, _ = run_coax(args, cwd=src, cache_dir=empty_cache, serve_dir=serve)
                    self.assertEqual(p.returncode, 0, f"{args} failed: {p.stderr}")
                self.assertEqual(list(empty_cache.iterdir()), [], "--no-check-cache must not touch $COAX_CHECK_CACHE")

                p_env0, _ = run_coax(
                    ["c", "prog.coax", "-o", str(root / "env0.c")],
                    cwd=src,
                    cache_dir=empty_cache,
                    serve_dir=serve,
                    extra_env={"COAX_CHECK_CACHE": "0"},
                )
                self.assertEqual(p_env0.returncode, 0, p_env0.stderr)
                self.assertEqual(list(empty_cache.iterdir()), [], "COAX_CHECK_CACHE=0 must not touch cache dir")

                # 2. Warm runs match --no-check-cache and COAX_CHECK_CACHE=0 byte-for-byte!
                p_w1, _ = run_coax(["c", "prog.coax", "-o", str(root / "warm1.c")], cwd=src, cache_dir=warm_cache, serve_dir=serve)
                p_w2, _ = run_coax(["c", "prog.coax", "-o", str(root / "warm2.c")], cwd=src, cache_dir=warm_cache, serve_dir=serve)
                p_wh, _ = run_coax(["header", "prog.coax", "--library", "-o", str(root / "warm.h")], cwd=src, cache_dir=warm_cache, serve_dir=serve)
                self.assertEqual(p_w1.returncode, 0, p_w1.stderr)
                self.assertEqual(p_w2.returncode, 0, p_w2.stderr)
                self.assertEqual(p_wh.returncode, 0, p_wh.stderr)
                self.assertTrue(len(cache_files(warm_cache)) > 0)

                nc_c = (root / "nc.c").read_bytes()
                env0_c = (root / "env0.c").read_bytes()
                warm1_c = (root / "warm1.c").read_bytes()
                warm2_c = (root / "warm2.c").read_bytes()
                self.assertEqual(warm1_c, nc_c, "cold cached C must match --no-check-cache byte-for-byte")
                self.assertEqual(warm2_c, nc_c, "warm cached C must match --no-check-cache byte-for-byte")
                self.assertEqual(warm2_c, env0_c, "warm cached C must match COAX_CHECK_CACHE=0 byte-for-byte")
                self.assertEqual((root / "warm.h").read_bytes(), (root / "nc.h").read_bytes())

                # Even against a populated warm_cache, --no-check-cache must execute all checks fresh (reused == 0)!
                t_bypass = root / "t_bypass.json"
                p_byp, _ = run_coax(
                    ["test", "prog.coax", "--no-check-cache", "--timings", str(t_bypass)],
                    cwd=src,
                    cache_dir=warm_cache,
                    serve_dir=serve,
                )
                self.assertEqual(p_byp.returncode, 0, p_byp.stderr)
                d_byp = json.loads(t_bypass.read_text())
                self.assertEqual(d_byp["check_reuse"]["reused"], 0)
                self.assertEqual(d_byp["check_reuse"]["run"], 3)
            finally:
                stop_serve(serve)

    def test_multi_unit_speedup_benchmark(self):
        with tempfile.TemporaryDirectory(prefix="coax-cutoff-bench-") as tmp:
            root = Path(tmp)
            src = root / "src"
            cache = root / "cache"
            serve = root / "serve"
            src.mkdir()
            cache.mkdir()
            serve.mkdir()
            try:
                loads = []
                calls = []
                for m in range(6):
                    loads.append(f"#load \"mod_{m}.coax\";\n")
                    calls.append(f"    total += mod_{m}_hash(seed + {m});\n")
                    (src / f"mod_{m}.coax").write_text(
                        f"mod_{m}_hash :: (seed: int) -> int #effects(all) {{\n"
                        f"    acc := seed + {m * 17 + 3};\n"
                        f"    for i: 0..<4000 {{\n"
                        f"        acc = ((acc * 1103515245 + 12345 + i) & 0x7fffffff);\n"
                        f"    }}\n"
                        f"    return acc;\n"
                        f"}}\n"
                        f"#forall \"mod_{m} deterministic\" x: 0..<40 {{\n"
                        f"    #assert mod_{m}_hash(x) == mod_{m}_hash(x);\n"
                        f"}}\n"
                        f"#test \"mod_{m} nonneg\" {{\n"
                        f"    #assert mod_{m}_hash(1) >= 0;\n"
                        f"}}\n"
                    )

                def make_app(leaf_bonus=1):
                    return (
                        "#authority;\n"
                        + "".join(loads)
                        + "aggregate_all :: (seed: int) -> int #effects(all) {\n"
                        + "    total := 0;\n"
                        + "".join(calls)
                        + "    return total;\n"
                        + "}\n"
                        + f"fast_leaf :: (x: int) -> int #effects(all) {{ return x + {leaf_bonus}; }}\n"
                        + "main :: () {}\n"
                        + "#test \"aggregate smoke\" { #assert aggregate_all(1) != -1; }\n"
                        + f"#test \"fast leaf check\" {{ #assert fast_leaf(10) == {10 + leaf_bonus}; }}\n"
                    )

                (src / "app.coax").write_text(make_app(leaf_bonus=1))
                run_coax(["check", "mod_0.coax", "--no-check-cache"], cwd=src, cache_dir=cache, serve_dir=serve)
                run_coax(["check", "mod_0.coax", "--no-check-cache"], cwd=src, cache_dir=cache, serve_dir=serve)

                t_cold_json = root / "bench_cold.json"
                p_cold, cold_sec = run_coax(
                    ["test", "app.coax", "--timings", str(t_cold_json)],
                    cwd=src,
                    cache_dir=cache,
                    serve_dir=serve,
                )
                self.assertEqual(p_cold.returncode, 0, p_cold.stderr)
                d_cold = json.loads(t_cold_json.read_text())
                self.assertEqual(d_cold["check_reuse"]["run"], 14)

                # Edit comment + add unreferenced proc in mod_0.coax -> 0 checks run!
                (src / "mod_0.coax").write_text(
                    "// edited comment\n"
                    + (src / "mod_0.coax").read_text()
                    + "\nmod_0_unused :: (x: int) -> int #effects(all) { return x + 7; }\n"
                )
                t_noop_json = root / "bench_noop.json"
                p_noop, noop_sec = run_coax(
                    ["test", "app.coax", "--timings", str(t_noop_json)],
                    cwd=src,
                    cache_dir=cache,
                    serve_dir=serve,
                )
                self.assertEqual(p_noop.returncode, 0, p_noop.stderr)
                d_noop = json.loads(t_noop_json.read_text())
                self.assertEqual(d_noop["check_reuse"]["run"], 0)
                self.assertEqual(d_noop["check_reuse"]["reused"], 14)

                # Edit ONLY fast_leaf in app.coax -> 13 heavy checks reused, ONLY 1 fast check runs in evaluator!
                (src / "app.coax").write_text(make_app(leaf_bonus=2))
                t_leaf_json = root / "bench_leaf.json"
                p_leaf, leaf_sec = run_coax(
                    ["test", "app.coax", "--timings", str(t_leaf_json)],
                    cwd=src,
                    cache_dir=cache,
                    serve_dir=serve,
                )
                self.assertEqual(p_leaf.returncode, 0, p_leaf.stderr)
                d_leaf = json.loads(t_leaf_json.read_text())
                self.assertEqual(d_leaf["check_reuse"]["run"], 1)
                self.assertEqual(d_leaf["check_reuse"]["reused"], 13)

                noop_speedup = cold_sec / max(noop_sec, 1e-4)
                leaf_speedup = cold_sec / max(leaf_sec, 1e-4)
                print(
                    f"\n[speedup] cold={cold_sec*1000:.1f}ms (14 run) -> "
                    f"unreferenced-edit={noop_sec*1000:.1f}ms (0 run, {noop_speedup:.1f}x) -> "
                    f"1-proc-edit={leaf_sec*1000:.1f}ms (1 run / 13 reused, {leaf_speedup:.1f}x)",
                    flush=True,
                )
                self.assertGreater(cold_sec, noop_sec)
                self.assertGreater(cold_sec, leaf_sec)
            finally:
                stop_serve(serve)


if __name__ == "__main__":
    unittest.main()
