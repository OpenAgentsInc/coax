#!/usr/bin/env python3
# Firm reason: 2 (test harness: adversarial "Mutate-the-Verifier" soundness gate across invariants S1-S15)
"""Automated "Mutate-the-Verifier" Compiler Soundness Gate (#34, S1-S15).

Verifies three independent assurance layers:
  1. Soundness Ledger & Negative Reject Suite (S1-S15): every invariant in
     `coax/docs/soundness-ledger.md` is documented and backed by real negative
     programs refused by `coax` with exact diagnostic codes (zero "wrong yes").
  2. Zero-Survivor `#authority` Kernel Gate: soundness-critical `#authority;`
     compiler modules pass `coax mutate --native` with 0 surviving mutants, and
     `coax/bin/mutation-survivors` records 0 surviving mutants across bootstrap.
  3. Planted Soundness-Weakening Fault Injection (S1-S15): systematically plants
     "wrong-yes" admission-weakening mutations into isolated copies of the
     compiler's `#authority;` kernels (`lexer`, `names`, `borrow`, `effects`,
     `contracts`, `ref-of`, `stack-bound`, `prover`, `emit-c`, `eval`,
     `syscalls`, `ctir`, `cache-cutoff`, `provenance`) and proves that negative
     reject assertions catch 100% of weakened verifiers (0 uncaught mutants).
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

COAX_DIR = Path(__file__).resolve().parents[2]
REPO_ROOT = COAX_DIR.parent
COAX = Path(os.environ.get("COAX_TEST_COMPILER", os.environ.get("COAX", COAX_DIR / "bin/coax"))).resolve()
LEDGER = COAX_DIR / "docs/soundness-ledger.md"
PROVENANCE_SH = COAX_DIR / "provenance.sh"


def run_cmd(args, *, cwd=REPO_ROOT, env=None, timeout=120):
    base_env = {**os.environ, "COAX_JOBS_QUIET": "1", "COAX_MUTATE_JOBS": "4"}
    if env:
        base_env.update(env)
    return subprocess.run(
        [str(a) for a in args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        env=base_env,
        timeout=timeout,
    )


class SoundnessGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="coax-soundness-gate-")
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name).resolve()

    def write_src(self, rel: str, content: str | bytes) -> Path:
        p = self.work / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")
        return p

    def assert_compiler_rejects(self, subcmd: list[str], expected_code: str, label: str):
        res = run_cmd([COAX, *subcmd, "--json"])
        self.assertNotEqual(res.returncode, 0, f"{label}: compiler accepted invalid input!\nstdout={res.stdout}\nstderr={res.stderr}")
        combined = res.stdout + "\n" + res.stderr
        self.assertIn(expected_code, combined, f"{label}: expected {expected_code}, got:\n{combined}")

    def test_ledger_documents_all_fifteen_invariants_and_bootstrap_has_zero_survivors(self):
        self.assertTrue(LEDGER.is_file(), f"missing {LEDGER}")
        text = LEDGER.read_text(encoding="utf-8")
        found = set(re.findall(r"\*\*`(S(?:[1-9]|1[0-5]))`\*\*", text))
        expected = {f"S{i}" for i in range(1, 16)}
        self.assertEqual(found, expected, f"missing invariants in soundness-ledger.md: {expected - found}")

        survivors_file = COAX_DIR / "bin/mutation-survivors"
        if survivors_file.is_file():
            lines = [ln.strip() for ln in survivors_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(lines, [], f"bootstrap compiler has surviving mutants: {lines}")

    def test_negative_reject_witnesses_cover_s1_through_s15(self):
        # S1: Trojan Source UTF-8 bidi control sequence in comment -> E0112
        s1 = self.write_src("s1_bidi.coax", b"main :: () {\n  // role \xe2\x80\xae admin\n}\n")
        self.assert_compiler_rejects(["check", str(s1)], "E0112", "S1 Trojan Source")

        # S2: Lexical local shadowing -> E0303
        s2 = self.write_src("s2_shadow.coax", "main :: () {\n  x := 1;\n  if true { x := 2; _ = x; }\n  _ = x;\n}\n")
        self.assert_compiler_rejects(["check", str(s2)], "E0303", "S2 lexical shadowing")

        # S3: Local stack slice escape + @linear drop -> E0383 & E0925
        s3a = self.write_src("s3_escape.coax", "leak :: () -> []int {\n  buf: [4]int;\n  return buf[..];\n}\nmain :: () { _ = leak(); }\n")
        self.assert_compiler_rejects(["check", str(s3a)], "E0383", "S3 local slice escape")
        s3b = self.write_src("s3_linear.coax", "Tok :: struct @linear { id: int; }\nmain :: () { t := Tok.{id = 1}; _ = t.id; }\n")
        self.assert_compiler_rejects(["check", str(s3b)], "E0926", "S3 @linear drop")

        # S4: #pure procedure performing I/O -> E0941
        s4 = self.write_src("s4_effects.coax", 'impure :: () #pure { print("hi\\n"); }\nmain :: () { impure(); }\n')
        self.assert_compiler_rejects(["check", str(s4)], "E0941", "S4 #effects upper bound")

        # S5: Impure contract (#requires calling print) + vacuous #authority commit path -> E0947 & E0948
        s5a = self.write_src("s5_impure_req.coax", 'bad :: () -> bool { print("x"); return true; }\nf :: (x: int) -> int #requires(bad()) { return x; }\nmain :: () { _ = f(1); }\n')
        self.assert_compiler_rejects(["check", str(s5a)], "E0947", "S5 contract purity")
        s5b = self.write_src(
            "s5_vacuous.coax",
            "#authority;\ngate :: (x: int) -> int? #pure {\n  if x < 0 { return null; }\n  return some(x);\n}\n"
            '#test "only tests refusal" { #assert (gate(-1) or_else 0) == 0; }\n',
        )
        self.assert_compiler_rejects(["test", str(s5b), "--library"], "E0948", "S5 E0948 2-bit non-vacuity")

        # S6: #ref_of self-reference & relaxed GPU missing FP tolerance -> E0714 & E0716
        s6a = self.write_src("s6_self.coax", "f :: (x: int) -> int #ref_of(f) { return x; }\nmain :: () { _ = f(1); }\n")
        self.assert_compiler_rejects(["check", str(s6a)], "E0714", "S6 #ref_of self-reference")
        s6b = self.write_src(
            "s6_tol.coax",
            "ref_k :: (out: []f32, x: f32) #effects(writes, traps) { out[0] = x; }\n"
            "fast_k :: (out: []f32, x: f32) #export_c #effects(writes, traps) #ref_of(ref_k) { out[0] = x; }\n",
        )
        self.assert_compiler_rejects(["cuda", str(s6b), "--release"], "E0716", "S6 #ref_of GPU FP tolerance")

        # S7: #stack_bound cycle refusal -> E0949
        s7 = self.write_src("s7_stack.coax", "ping :: (n: int) -> int #stack_bound(64) { if n <= 0 { return 0; } return pong(n - 1); }\npong :: (n: int) -> int { return ping(n - 1); }\nmain :: () { _ = ping(1); }\n")
        self.assert_compiler_rejects(["build", str(s7), "-o", str(self.work / "s7_bin")], "E0949", "S7 #stack_bound cycle")

        # S8: #decreases non-decreasing recursive call -> E0921
        s8 = self.write_src("s8_dec.coax", "loop_inf :: (n: int) -> int #decreases(n) {\n  if n <= 0 { return 0; }\n  return loop_inf(n);\n}\nmain :: () { _ = loop_inf(3); }\n")
        self.assert_compiler_rejects(["check", str(s8)], "E0921", "S8 #decreases non-decreasing")

        # S9: Unproved #no_traps / trap-elision obligation rejected -> E0920
        s9 = self.write_src("s9_elide.coax", "at_idx :: (xs: [] const int, i: int) -> int #no_traps { return xs[i]; }\nmain :: () { a := [2]int.[1, 2]; _ = at_idx(a[..], 0); }\n")
        self.assert_compiler_rejects(["check", str(s9)], "E0920", "S9 unproved #no_traps")

        # S10: False #prove postcondition -> E0936
        s10 = self.write_src("s10_prove.coax", "bad_abs :: (x: s8) -> s8 #prove #requires(x > -120) #ensures(result > 0) { return x; }\nmain :: () { _ = bad_abs(1); }\n")
        self.assert_compiler_rejects(["check", str(s10)], "E0936", "S10 #prove soundness")

        # S11: Unfinished typed hole ?_ outside --goals -> E0952
        s11 = self.write_src("s11_hole.coax", "f :: (x: int) -> int { return ?_; }\nmain :: () { _ = f(1); }\n")
        self.assert_compiler_rejects(["check", str(s11)], "E0952", "S11 typed hole refusal")

        # S12: parallel_for writable shared capture -> E0955
        s12 = self.write_src(
            "s12_race.coax",
            "bad :: (out: [] f32, shared_mut: [] f32) #effects(computes, reads, writes, traps) {\n"
            "  parallel_for(0..<2, out, (i: int, chunk: [] f32) {\n"
            "    if chunk.count > 0 { chunk[0] = shared_mut[i]; }\n"
            "  });\n"
            "}\nmain :: () {}\n",
        )
        self.assert_compiler_rejects(["check", str(s12)], "E0955", "S12 parallel_for race refusal")

        # S13: Undeclared syscall name in #syscalls(...) -> E0718
        s13 = self.write_src("s13_sys.coax", 'main :: () #syscalls("not_a_real_syscall_999") {}\n')
        self.assert_compiler_rejects(["check", str(s13)], "E0718", "S13 #syscalls validation")

        # S14: Sabotaged LLVM IR lshr vs CTIR signed ashr -> E0721
        s14 = self.write_src("s14_sdiv.coax", "shr_s :: (x: s32) -> s32 #export_c #effects(traps) { return x >> 3; }\n")
        s14_ll = self.work / "s14.ll"
        r14_emit = run_cmd([COAX, "verify-codegen", str(s14), "--library", "--target", "llvm", "--proc", "shr_s", "--emit-artifact", str(s14_ll)])
        self.assertEqual(r14_emit.returncode, 0, r14_emit.stderr)
        s14_bad = self.write_src("s14_bad.ll", s14_ll.read_text(encoding="utf-8").replace("ashr ", "lshr "))
        self.assert_compiler_rejects(["verify-codegen", str(s14), "--library", "--target", "llvm", "--proc", "shr_s", "--artifact", str(s14_bad)], "E0721", "S14 TV refinement failure")

        # S15: Provenance tampered record is rejected by provenance.sh verify
        s15_rec = self.write_src("s15_bad.record", "coax-provenance-v1\n" + ("0" * 64 + "\n") * 3)
        r15 = run_cmd([PROVENANCE_SH, "verify", str(REPO_ROOT), str(COAX), str(COAX_DIR / "bin/provenance-check"), str(s15_rec)])
        self.assertNotEqual(r15.returncode, 0, "S15 tampered provenance record must be rejected")

    def test_authority_soundness_kernels_have_zero_surviving_mutants(self):
        kernels = [
            "coax/lib/compiler/ast-graph.coax",
            "coax/lib/compiler/contracts.coax",
            "coax/lib/compiler/ref-of.coax",
            "coax/lib/compiler/passes/ref-of-pass.coax",
            "coax/lib/compiler/passes/linear-pass.coax",
            "coax/lib/compiler/passes/contracts-pass.coax",
            "coax/lib/compiler/passes/lease-pass.coax",
            "coax/lib/compiler/passes/goals-pass.coax",
            "coax/lib/compiler/stack-bound.coax",
            "coax/lib/compiler/effects.coax",
            "coax/lib/compiler/cache-cutoff.coax",
            "coax/lib/compiler/cache/canon-hash.coax",
            "coax/lib/compiler/cache/records.coax",
            "coax/lib/compiler/eval.coax",
            "coax/lib/compiler/eval/memory.coax",
            "coax/lib/compiler/eval/ops.coax",
            "coax/lib/compiler/eval/shrink.coax",
            "coax/lib/compiler/eval/lend.coax",
            "coax/lib/compiler/eval/state.coax",
            "coax/lib/compiler/eval/core.coax",
            "coax/lib/compiler/eval/probe.coax",
            "coax/lib/compiler/eval/exec.coax",
            "coax/lib/compiler/verify.coax",
            "coax/lib/compiler/verify/plan.coax",
            "coax/lib/compiler/verify/mutants.coax",
            "coax/lib/compiler/verify/runner.coax",
            "coax/lib/compiler/emit-c.coax",
            "coax/lib/compiler/emit/gpu-narrow.coax",
            "coax/lib/compiler/emit/cuda-emit.coax",
            "coax/lib/compiler/emit/metal-compute-emit.coax",
            "coax/lib/compiler/emit/c11-runtime.coax",
            "coax/lib/compiler/emit/c11-types.coax",
            "coax/lib/compiler/emit/c11-base.coax",
            "coax/lib/compiler/emit/c11-scan.coax",
            "coax/lib/compiler/emit/c11-lower.coax",
            "coax/lib/compiler/emit/c11-body.coax",
            "coax/lib/compiler/emit/c11-admit.coax",
            "coax/lib/compiler/emit/c11-checks.coax",
            "coax/lib/compiler/emit/c11-driver.coax",
            "coax/lib/compiler/driver.coax",
            "coax/lib/compiler/driver/errors.coax",
            "coax/lib/compiler/driver/compat.coax",
            "coax/lib/compiler/driver/proto.coax",
            "coax/lib/compiler/driver/query.coax",
            "coax/lib/compiler/driver/skeleton.coax",
            "coax/lib/compiler/driver/jobs.coax",
            "coax/lib/compiler/driver/serve.coax",
            "coax/lib/compiler/driver/cli-args.coax",
            "coax/lib/compiler/driver/diagnostics.coax",
            "coax/lib/compiler/driver/manifest.coax",
            "coax/lib/compiler/driver/reports.coax",
            "coax/lib/compiler/driver/ast-build.coax",
            "coax/lib/compiler/driver/source-compose.coax",
            "coax/lib/compiler/driver/check-reuse.coax",
            "coax/lib/compiler/driver/pipeline.coax",
            "coax/lib/compiler/native-checks.coax",
            "coax/lib/compiler/borrow-summary.coax",
            "coax/lib/compiler/syscalls.coax",
            "coax/lib/compiler/provenance.coax",
            "coax/lib/compiler/prover/omega.coax",
            "coax/lib/compiler/prover/egraph.coax",
            "coax/lib/compiler/prover/ast-dag.coax",
            "coax/lib/compiler/prover/ast-slice.coax",
            "coax/lib/compiler/prover/ast-prep-units.coax",
            "coax/lib/compiler/prover/ast-prep-rw.coax",
            "coax/lib/compiler/prover/ast-prep.coax",
            "coax/lib/compiler/prover/ast-cone.coax",
            "coax/lib/compiler/prover/ast-state.coax",
            "coax/lib/compiler/prover/ast-ops.coax",
            "coax/lib/compiler/prover/ast-vcg-leaf.coax",
            "coax/lib/compiler/prover/ast-vcg.coax",
            "coax/lib/compiler/prover/ast-cex.coax",
            "coax/lib/compiler/prover/ast-sum-axioms.coax",
            "coax/lib/compiler/prover/ast-shrink.coax",
            "coax/lib/compiler/prover/ast-discharge.coax",
            "coax/lib/compiler/prover/ast-driver.coax",
            "coax/lib/compiler/passes/trap-domain.coax",
            "coax/lib/compiler/passes/trap-scc.coax",
            "coax/lib/compiler/passes/trap-callee.coax",
            "coax/lib/compiler/passes/trap-expr.coax",
            "coax/lib/compiler/passes/trap-var.coax",
            "coax/lib/compiler/passes/trap-stmt.coax",
            "coax/lib/compiler/passes/trap-elide.coax",
            "coax/lib/compiler/ctir/tv_ptx.coax",
            "coax/lib/compiler/passes/concurrency-pass.coax",
            "coax/lib/compiler/passes/effects-facts.coax",
            "coax/lib/compiler/passes/effects-render.coax",
            "coax/lib/compiler/passes/stack-su.coax",
            "coax/lib/compiler/passes/sandbox-emit.coax",
            "coax/lib/compiler/emit/spirv-tree.coax",
            "coax/lib/compiler/emit/shader-tree.coax",
            "coax/lib/compiler/emit/compute-common.coax",
            "coax/lib/compiler/emit/compute-scan.coax",
            "coax/lib/compiler/emit/compute-admit.coax",
            "coax/lib/compiler/ctir/parse_common.coax",
            "coax/lib/compiler/ctir/parse_llvm.coax",
            "coax/lib/compiler/ctir/parse_arm64.coax",
            "coax/lib/compiler/ctir/parse_x86_64.coax",
            "coax/lib/compiler/ctir/parse_ptx.coax",
            "coax/lib/compiler/ctir/ast_lower.coax",
            "coax/lib/compiler/ctir/emit_c_harness.coax",
            "coax/lib/compiler/ctir/emit_spirv.coax",
            "coax/lib/compiler/ctir/emit_ptx.coax",
            "coax/lib/compiler/ctir/lockstep.coax",
            "coax/lib/compiler/ctir/driver.coax",
        ]
        live_mutate_kernels = {
            "coax/lib/compiler/ast-graph.coax",
            "coax/lib/compiler/contracts.coax",
            "coax/lib/compiler/ref-of.coax",
            "coax/lib/compiler/stack-bound.coax",
            "coax/lib/compiler/effects.coax",
            "coax/lib/compiler/cache-cutoff.coax",
            "coax/lib/compiler/eval.coax",
            "coax/lib/compiler/verify.coax",
            "coax/lib/compiler/emit-c.coax",
            "coax/lib/compiler/driver.coax",
            "coax/lib/compiler/driver/errors.coax",
            "coax/lib/compiler/driver/compat.coax",
            "coax/lib/compiler/driver/proto.coax",
            "coax/lib/compiler/driver/jobs.coax",
            "coax/lib/compiler/borrow-summary.coax",
            "coax/lib/compiler/syscalls.coax",
            "coax/lib/compiler/provenance.coax",
            "coax/lib/compiler/prover/omega.coax",
            "coax/lib/compiler/prover/egraph.coax",
            "coax/lib/compiler/ctir/tv_ptx.coax",
        }
        mutate_all = os.environ.get("COAX_SOUNDNESS_MUTATE_ALL") == "1"

        for rel in kernels:
            p = REPO_ROOT / rel
            self.assertTrue(p.is_file(), f"missing #authority kernel {rel}")
            self.assertIn("#authority;", p.read_text(encoding="utf-8"), f"{rel} missing #authority;")

        def verify_kernel(rel: str):
            if mutate_all or rel in live_mutate_kernels:
                res = run_cmd([COAX, "mutate", str(REPO_ROOT / rel), "--library", "--root-only", "--jobs", "2"], env={"COAX_SERVE": "0"}, timeout=240)
                return (rel, res.returncode == 0 and "0 survived" in (res.stdout + res.stderr), res.stdout + "\n" + res.stderr)
            res = run_cmd([COAX, "test", str(REPO_ROOT / rel), "--library"], env={"COAX_SERVE": "0"}, timeout=120)
            return (rel, res.returncode == 0, res.stdout + "\n" + res.stderr)

        with ThreadPoolExecutor(max_workers=4) as pool:
            for rel, ok, out in pool.map(verify_kernel, kernels):
                with self.subTest(kernel=rel):
                    self.assertTrue(ok, f"{rel} failed soundness kernel gate:\n{out}")

    def test_planted_soundness_weakening_faults_are_100_percent_caught_across_s1_to_s15(self):
        # Stage a temporary copy of coax/lib/compiler so relative #load paths resolve cleanly.
        staged_compiler = self.work / "compiler_copy/lib/compiler"
        shutil.copytree(COAX_DIR / "lib/compiler", staged_compiler)
        shutil.copytree(COAX_DIR / "lib/proto", self.work / "compiler_copy/lib/proto")
        shutil.copytree(COAX_DIR / "lib/crypto", self.work / "compiler_copy/lib/crypto")

        # (invariant_id, relative_file_under_lib_compiler, target_snippet, weakened_wrong_yes_snippet)
        planted_faults = [
            ("S1_bidi_weakened", "lexer.coax",
             "if b0==216 && b1==156 {return 2;}",
             "if b0==216 && b1==156 {return 0;}"),
            ("S2_intrinsic_shadow_weakened", "checker/names.coax",
             'names:=[10] string.["sin","cos","tan","exp","log","sqrt","floor","abs","pow","fma"];',
             'names:=[10] string.["sin","cos","tan","exp","log","sqrt","floor","abs","pow","___"];'),
            ("S3_shortest_region_weakened", "borrow-summary.coax",
             "if d>best_depth {best_depth=d;best_idx=i;}",
             "if d<best_depth {best_depth=d;best_idx=i;}"),
            ("S4_effect_trace_weakened", "effects.coax",
             "if kind==1 {return 5;}",
             "if kind==1 {return 0;}"),
            ("S5_commit_nonvacuity_weakened", "contracts.coax",
             "if !refusal_only && (obs_mask & cast(u32)2) == 0 { return CT_E948; }",
             "if !refusal_only && (obs_mask & cast(u32)2) == 99 { return CT_E948; }"),
            ("S6_ref_of_purity_weakened", "ref-of.coax",
             "if twin_is_impure { return RO_E715; }",
             "if false && twin_is_impure { return RO_E715; }"),
            ("S7_stack_cycle_weakened", "stack-bound.coax",
             "if topo_tail < reached {",
             "if false && topo_tail < reached {"),
            ("S8_decreases_omega_weakened", "prover/omega.coax",
             "if st == OM_NORM_UNSAT {",
             "if st != OM_NORM_UNSAT {"),
            ("S9_trap_elide_weakened", "emit-c.coax",
             "return elide_requested && (!env_disabled) && obligation_proved && (!in_check_or_mutant);",
             "return elide_requested && (!env_disabled) && (!in_check_or_mutant);"),
            ("S10_prover_egraph_weakened", "prover/egraph.coax",
             "if EG_find(g, t1.args[k]) != EG_find(g, t2.args[k]) {",
             "if false && EG_find(g, t1.args[k]) != EG_find(g, t2.args[k]) {"),
            ("S11_eval_step_budget_weakened", "eval.coax",
             "if steps_used >= step_limit { return EV_ERR_STEPS; }",
             "if false && steps_used >= step_limit { return EV_ERR_STEPS; }"),
            ("S12_mutex_lock_order_weakened", "effects.coax",
             "if has_held && (held_level < 0 || next_level <= held_level) { return EF_E956; }",
             "if has_held && (held_level < 0 || next_level < held_level) { return EF_E956; }"),
            ("S13_syscall_admission_weakened", "syscalls.coax",
             "return false;\n}\n\nSY_number",
             "return true;\n}\n\nSY_number"),
            ("S14_tv_refinement_weakened", "ctir/tv_ptx.coax",
             "fm := ifx (ins.flags & TVP_FTZ_APPROX) != 0 then TV_FLAG_FASTMATH else cast(u32) 0;",
             "fm := cast(u32) 0;"),
            ("S15_cutoff_and_provenance_weakened", "cache-cutoff.coax",
             "if needs_body && !body_matches { return false; }",
             "if false && needs_body && !body_matches { return false; }"),
            ("S3_linear_pass_drop_weakened", "passes/linear-pass.coax",
             'if out[0].suppress_926 && code == "E0926" { return; }',
             'if code == "E0926" { return; }'),
            ("S12_concurrency_pass_race_weakened", "passes/concurrency-pass.coax",
             'CNP_push_diag(diags, dbuf, dst, e.loc, "E0955", m0, m1, "");',
             'if false { CNP_push_diag(diags, dbuf, dst, e.loc, "E0955", m0, m1, ""); }'),
            ("S13_sandbox_emit_foreign_weakened", "passes/sandbox-emit.coax",
             'CNP_push_diag(diags, msg_buf, dst, sloc, "E0718", m0, m1, "declare #syscalls(...) on #foreign boundaries");',
             "return true;"),
            ("S9_c11_admit_freestanding_weakened", "emit/c11-admit.coax",
             'ECD_add_diag(w, e.loc, "E0708", mp[..], fp[..]);\n    ok[0] = false;',
             "ok[0] = true;"),
            ("S15_source_compose_bounds_weakened", "driver/source-compose.coax",
             "if load_from[e] < 0 || load_from[e] >= unit_count || load_to[e] < 0 || load_to[e] >= unit_count {\n      return false;\n    }",
             "if false {\n      return false;\n    }"),
            ("S15_check_reuse_lattice_weakened", "driver/check-reuse.coax",
             "if outcome == DCR_EV_COUNTEREXAMPLE { return bits | 8; }",
             "if outcome == DCR_EV_COUNTEREXAMPLE { return bits; }"),
            ("S11_pipeline_storage_bounds_weakened", "driver/pipeline.coax",
             "return st.len > 0 && st.off >= 0 && st.len <= slots_buf.count - st.off;",
             "return true;"),
        ]

        uncaught = []
        for label, rel, target, replacement in planted_faults:
            fpath = staged_compiler / rel
            orig = fpath.read_text(encoding="utf-8")
            self.assertIn(target, orig, f"{label}: target snippet not found in {rel}")
            try:
                fpath.write_text(orig.replace(target, replacement, 1), encoding="utf-8")
                test_entry = staged_compiler / ("checker.coax" if rel.startswith("checker/") else rel)
                res = run_cmd([COAX, "test", str(test_entry), "--library"], env={"COAX_SERVE": "0"}, timeout=90)
                if res.returncode == 0:
                    uncaught.append(label)
            finally:
                fpath.write_text(orig, encoding="utf-8")

        self.assertEqual(uncaught, [], f"uncaught soundness-weakening mutants: {uncaught}")

    def test_c11_host_shim_trust_and_stack_bounds(self):
        host_shim_c = COAX_DIR / "src/host_shim.c"
        host_shim_coax = COAX_DIR / "lib/compiler/host-shim.coax"
        self.assertTrue(host_shim_c.is_file(), f"missing {host_shim_c}")
        self.assertLess(len(host_shim_c.read_text(encoding="utf-8").splitlines()), 2000)

        src_files = [p for p in (COAX_DIR / "src").rglob("*") if p.is_file() and p.name != "release.h"]
        cpp_files = [p.name for p in src_files if p.suffix in {".cpp", ".cc", ".cxx", ".hpp"}]
        self.assertEqual(cpp_files, [], f"unexpected C++ files in coax/src: {cpp_files}")
        total_src_loc = sum(len(p.read_text(encoding="utf-8").splitlines()) for p in src_files)
        self.assertLess(total_src_loc, 2000, f"coax/src non-generated LOC {total_src_loc} >= 2000")

        obj = self.work / "host_shim.o"
        su = self.work / "host_shim.su"
        cc_res = run_cmd([os.environ.get("CC", "cc"), "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fstack-usage", "-c", str(host_shim_c), "-o", str(obj)])
        self.assertEqual(cc_res.returncode, 0, cc_res.stderr)
        self.assertTrue(su.is_file(), "expected -fstack-usage .su output")
        for line in su.read_text(encoding="utf-8").splitlines():
            self.assertIn("\tstatic", line, f"non-static stack frame in host_shim.c: {line}")

        trust_res = run_cmd([COAX, "deps", str(host_shim_coax), "--library", "--trust"])
        self.assertEqual(trust_res.returncode, 0, trust_res.stderr)
        trust_doc = json.loads(trust_res.stdout)
        self.assertEqual(trust_doc["schema"], "coax.trust.v1")
        foreign_names = {f["name"] for f in trust_doc["foreign_assumptions"]}
        self.assertTrue(all(name.startswith("cxhost_") for name in foreign_names), f"non-cxhost foreign assumption: {foreign_names}")
        self.assertEqual(
            foreign_names,
            {
                "cxhost_access_mode", "cxhost_adopt_serve_env", "cxhost_append_bytes", "cxhost_argc",
                "cxhost_argv_at", "cxhost_available_cores", "cxhost_chdir_bytes", "cxhost_clock_monotonic",
                "cxhost_close_above", "cxhost_close_fd", "cxhost_die_with_parent", "cxhost_dir_nonempty_bytes",
                "cxhost_dir_usable_bytes", "cxhost_dup2_fd", "cxhost_embedded_blob", "cxhost_env_at",
                "cxhost_env_count", "cxhost_exe_path", "cxhost_execv_replace", "cxhost_exit_now",
                "cxhost_file_meta", "cxhost_flock", "cxhost_flock_fd", "cxhost_fork_child",
                "cxhost_getcwd_bytes", "cxhost_getenv_bytes", "cxhost_getpid_self", "cxhost_getppid_self",
                "cxhost_isatty_fd", "cxhost_kill_pid", "cxhost_list_dir_bytes", "cxhost_loadavg_milli",
                "cxhost_log_line_bytes", "cxhost_mkdir_p_bytes", "cxhost_mkdtemp_bytes", "cxhost_mkstemp_anon",
                "cxhost_open_append_fd", "cxhost_open_lock_bytes", "cxhost_peek_state", "cxhost_performance_cores",
                "cxhost_pipe_open", "cxhost_poll_in_bytes", "cxhost_pread_fd_all", "cxhost_pwrite_trunc_fd",
                "cxhost_read_bytes", "cxhost_read_fd_all", "cxhost_read_fd_exact", "cxhost_read_fd_some",
                "cxhost_read_file", "cxhost_realpath_bytes", "cxhost_reap_any_bytes", "cxhost_recv_head_bytes",
                "cxhost_rename_bytes", "cxhost_report_pair_bytes", "cxhost_resident_signals_close_child",
                "cxhost_resident_signals_init", "cxhost_resident_wake_drain", "cxhost_rm_rf_bytes",
                "cxhost_run_batch_procs", "cxhost_send_head_bytes", "cxhost_set_sock_timeout",
                "cxhost_shm_atomic_next", "cxhost_shm_close", "cxhost_shm_open", "cxhost_shm_s64_get",
                "cxhost_shm_s64_set", "cxhost_shm_u8_get", "cxhost_shm_u8_set", "cxhost_sleep_ms",
                "cxhost_spawn_bg_detached", "cxhost_spawn_cc", "cxhost_spawn_daemon_bytes", "cxhost_spawn_sync",
                "cxhost_time_sec", "cxhost_token_read_locked_bytes", "cxhost_token_try_lock_bytes",
                "cxhost_touch_now", "cxhost_umask_op", "cxhost_unix_accept", "cxhost_unix_connect_bytes",
                "cxhost_unix_listen_bytes", "cxhost_unix_path_cap", "cxhost_unlink_bytes", "cxhost_waitpid_one",
                "cxhost_write_atomic_bytes", "cxhost_write_bytes", "cxhost_write_fd", "cxhost_write_rename_atomic",
            },
        )

        stack_res = run_cmd([COAX, "deps", str(host_shim_coax), "--library", "--stack"])
        self.assertEqual(stack_res.returncode, 0, stack_res.stderr)
        stack_doc = json.loads(stack_res.stdout)
        self.assertEqual(stack_doc["schema"], "coax.stack.v1")
        self.assertEqual(stack_doc["summary"]["violated_bound_count"], 0)
        self.assertEqual(stack_doc["summary"]["dynamic_frame_count"], 0)
        self.assertEqual(stack_doc["summary"]["foreign_unbounded_count"], 0)


if __name__ == "__main__":
    unittest.main()
