#!/usr/bin/env python3
# Firm reason: 2 (independent CLI, multi-target codegen, and binary/assembly sabotage oracle for CTIR lockstep E0720 and translation validation E0721; no product implementation)
"""Verify CTIR three-way differential lockstep (E0720), multi-target translation validation (coax verify-codegen, coax.tv.v1, E0721), real #authority crypto/codec/compute kernels, and planted miscompilation catches (#33)."""
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
COMPILER = Path(os.environ.get("COAX_TEST_COMPILER", os.environ.get("COAX_BIN", ROOT / "bin/coax")))


def run_coax(*args, ok=True, timeout=120, extra_env=None):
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


class CtirTvTests(unittest.TestCase):
    def test_three_way_lockstep_and_e0720_refusal(self):
        src_text = """
tx_helper :: (s: [] s32, x: s32) -> s32 #effects(reads, writes, traps) {
  #transaction {
    s[0] = 99;
    if x < 0 { return -1; }
  }
  return s[0];
}

helper_step :: (x: s32) -> s32 #effects(all) {
  buf := [4] s32.[10, 20, 30, 40];
  defer { buf[1] = add_wrap(buf[1], 1); }
  r := tx_helper(buf[..], x);
  sum: s32 = r;
  for i: 0..<4 { sum = sum + buf[i]; }
  return sum;
}

add_two :: (x: s32) -> s32 #effects(all) {
  return x + 2;
}

#test "lockstep agreement across defer, transactions, loops, short-circuit, and slices" {
  #assert add_two(5) == 7;
  #assert helper_step(5) == 288;
  #assert helper_step(-3) == 188;
  z: s32 = 0;
  #assert (z == 0 || (10 / z) == 1);
}
"""
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "lockstep.coax"
            f.write_text(src_text)
            run_coax("test", str(f), "--library", extra_env={"COAX_CTIR_LOCKSTEP": "1", "COAX_NATIVE_CHECKS": "compare"})
            _, _, _, err = run_coax("test", str(f), "--library", ok=False, extra_env={"COAX_CTIR_LOCKSTEP": "1", "COAX_SABOTAGE_CTIR": "1"})
            self.assertIn("E0720", err)

    def test_real_authority_kernels_across_all_targets_and_receipt_determinism(self):
        with tempfile.TemporaryDirectory() as td:
            r1 = Path(td) / "sha_r1.json"
            r2 = Path(td) / "sha_r2.json"
            run_coax("verify-codegen", "coax/lib/crypto/sha256-kernel.coax", "--proc", "S_sum2", "--target", "all", "--opt", "2", "--receipt", str(r1))
            run_coax("verify-codegen", "coax/lib/crypto/sha256-kernel.coax", "--proc", "S_sum2", "--target", "all", "--opt", "2", "--receipt", str(r2))
            j1 = json.loads(r1.read_text())
            j2 = json.loads(r2.read_text())
            self.assertEqual(j1["schema"], "coax.tv.v1")
            self.assertTrue(j1["ok"] and j1["lockstep_ok"])
            self.assertEqual(len(j1["results"]), 5)
            self.assertEqual(j1, j2)

            # SHA-256 (S_rotr, S_sum2, S_length), ML-KEM (Mont16 & Canon), CUDA dp4a, and Apple dot_s8x4 across all targets
            run_coax("verify-codegen", "coax/lib/crypto/sha256-kernel.coax", "--proc", "S_rotr", "--target", "llvm,arm64,x86_64,ptx", "--opt", "2")
            run_coax("verify-codegen", "coax/lib/crypto/sha256-kernel.coax", "--proc", "S_sum2", "--target", "all", "--opt", "0")
            run_coax("verify-codegen", "coax/lib/crypto/sha256-kernel.coax", "--proc", "S_length", "--target", "all", "--opt", "2")
            run_coax("verify-codegen", "coax/lib/crypto/ml_kem.coax", "--proc", "mlkem_mont16", "--target", "ptx,spirv", "--release")
            run_coax("verify-codegen", "coax/lib/crypto/ml_kem.coax", "--proc", "mlkem_canon_s32", "--target", "ptx,spirv", "--release")
            dp4a_rec = Path(td) / "dp4a.json"
            run_coax("verify-codegen", "coax/lib/compute/mma.coax", "--proc", "cu_dp4a", "--target", "all", "--opt", "2", "--receipt", str(dp4a_rec))
            dj = json.loads(dp4a_rec.read_text())
            self.assertTrue(dj["ok"])
            self.assertEqual({row["target"] for row in dj["results"]}, {"llvm", "arm64", "x86_64", "ptx", "spirv"})
            run_coax("verify-codegen", "coax/lib/compute/apple.coax", "--proc", "am_dot_s8x4", "--target", "llvm,arm64,x86_64,spirv", "--opt", "2")

    def test_planted_miscompilations_refused_with_e0721_and_counterexample(self):
        src_text = """
arith_shr :: (x: s32) -> s32 #effects(all) {
  return x >> 3;
}

guarded_store :: (buf: [] u8, idx: int, v: u8) #effects(reads, writes, traps) {
  #assert v < 100;
  buf[idx] = v;
}

strict_fadd :: (a: f32, b: f32) -> f32 #effects(all) {
  return a + b;
}
"""
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "sabotage.coax"
            f.write_text(src_text)

            # 1. LLVM IR sabotage: ashr -> lshr
            ll = Path(td) / "shr.ll"
            run_coax("verify-codegen", str(f), "--proc", "arith_shr", "--target", "llvm", "--opt", "2", "--emit-artifact", str(ll))
            bad_ll = Path(td) / "shr_bad.ll"
            ll_txt = ll.read_text()
            self.assertIn("ashr", ll_txt)
            bad_ll.write_text(ll_txt.replace("ashr", "lshr", 1))
            _, _, _, err = run_coax("verify-codegen", str(f), "--proc", "arith_shr", "--target", "llvm", "--artifact", str(bad_ll), ok=False)
            self.assertIn("E0721", err)
            self.assertIn("counterexample: x =", err)

            # 2. ARM64 sabotage: asr -> lsr
            s_arm = Path(td) / "shr_arm64.s"
            run_coax("verify-codegen", str(f), "--proc", "arith_shr", "--target", "arm64", "--opt", "2", "--emit-artifact", str(s_arm))
            bad_arm = Path(td) / "shr_arm64_bad.s"
            arm_txt = s_arm.read_text()
            self.assertIn("asr", arm_txt)
            bad_arm.write_text(arm_txt.replace("asr", "lsr", 1))
            _, _, _, err = run_coax("verify-codegen", str(f), "--proc", "arith_shr", "--target", "arm64", "--artifact", str(bad_arm), ok=False)
            self.assertIn("E0721", err)
            self.assertIn("counterexample: x =", err)

            # 3. x86_64 sabotage: sarl -> shrl
            s_x86 = Path(td) / "shr_x86.s"
            run_coax("verify-codegen", str(f), "--proc", "arith_shr", "--target", "x86_64", "--opt", "2", "--emit-artifact", str(s_x86))
            bad_x86 = Path(td) / "shr_x86_bad.s"
            x86_txt = s_x86.read_text()
            self.assertIn("sarl", x86_txt)
            bad_x86.write_text(x86_txt.replace("sarl", "shrl", 1))
            _, _, _, err = run_coax("verify-codegen", str(f), "--proc", "arith_shr", "--target", "x86_64", "--artifact", str(bad_x86), ok=False)
            self.assertIn("E0721", err)
            self.assertIn("counterexample: x =", err)

            # 4. PTX sabotage: shr.s32 -> shr.u32
            ptx = Path(td) / "shr.ptx"
            run_coax("verify-codegen", str(f), "--proc", "arith_shr", "--target", "ptx", "--emit-artifact", str(ptx))
            bad_ptx = Path(td) / "shr_bad.ptx"
            ptx_txt = ptx.read_text()
            self.assertIn("shr.s32", ptx_txt)
            bad_ptx.write_text(ptx_txt.replace("shr.s32", "shr.u32", 1))
            _, _, _, err = run_coax("verify-codegen", str(f), "--proc", "arith_shr", "--target", "ptx", "--artifact", str(bad_ptx), ok=False)
            self.assertIn("E0721", err)
            self.assertIn("counterexample: x =", err)

            # 5. SPIR-V binary word sabotage: OpShiftRightArithmetic (195) -> OpShiftRightLogical (194)
            spv = Path(td) / "shr.spv"
            run_coax("verify-codegen", str(f), "--proc", "arith_shr", "--target", "spirv", "--emit-artifact", str(spv))
            raw = spv.read_bytes()
            words = list(struct.unpack(f"<{len(raw)//4}I", raw))
            patched = False
            i = 5
            while i < len(words):
                wc = words[i] >> 16
                op = words[i] & 0xFFFF
                if op == 195:
                    words[i] = (wc << 16) | 194
                    patched = True
                    break
                i += max(1, wc)
            self.assertTrue(patched)
            bad_spv = Path(td) / "shr_bad.spv"
            bad_spv.write_bytes(struct.pack(f"<{len(words)}I", *words))
            _, _, _, err = run_coax("verify-codegen", str(f), "--proc", "arith_shr", "--target", "spirv", "--artifact", str(bad_spv), ok=False)
            self.assertIn("E0721", err)
            self.assertIn("counterexample: x =", err)

            # 6. Strict IEEE-754 refuses -ffast-math across LLVM/PTX/SPIR-V
            for tgt in ("llvm", "ptx", "spirv"):
                _, _, _, err = run_coax("verify-codegen", str(f), "--proc", "strict_fadd", "--target", tgt, "--fast-math", ok=False)
                self.assertIn("E0721", err)
                self.assertIn("fast-math", err)
                run_coax("verify-codegen", str(f), "--proc", "strict_fadd", "--target", tgt)

            # 7. Slice memory verification on guarded_store
            run_coax("verify-codegen", str(f), "--proc", "guarded_store", "--target", "llvm", "--opt", "2", "--slice-len", "4")


if __name__ == "__main__":
    unittest.main()
