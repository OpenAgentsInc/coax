#!/usr/bin/env python3
# Firm reason: 2 (independent compiler, BPF ELF/section/symbol and verifier-rule oracle; no product implementation)
"""Verify `coax c --bpf` restricted BPF C profile (sched_ext & lsm/bpf)."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
COMPILER = Path(os.environ.get("COAX_BIN", ROOT / "bin/coax"))

LLVM_CLANG = "/opt/homebrew/opt/llvm/bin/clang"
LLVM_NM = "/opt/homebrew/opt/llvm/bin/llvm-nm"
LLVM_OBJDUMP = "/opt/homebrew/opt/llvm/bin/llvm-objdump"
CLANG = LLVM_CLANG if Path(LLVM_CLANG).is_file() else (shutil.which("clang") or "clang")
NM = LLVM_NM if Path(LLVM_NM).is_file() else (shutil.which("llvm-nm") or shutil.which("nm") or "nm")
OBJDUMP = LLVM_OBJDUMP if Path(LLVM_OBJDUMP).is_file() else (shutil.which("llvm-objdump") or "llvm-objdump")

FORBIDDEN_HEADERS = ("<stdio.h>", "<stdlib.h>", "<string.h>", "<math.h>")
FORBIDDEN_PATTERNS = (
    r"\babort\s*\(",
    r"\b__builtin_trap\s*\(",
    r"\bcoax_os_trap\s*\(",
    r"\bprintf\s*\(",
    r"\bfprintf\s*\(",
    r"\bmalloc\s*\(",
    r"\bfree\s*\(",
    r"\bmemcpy\s*\(",
    r"\bmemset\s*\(",
    r"\bmemcmp\s*\(",
)


def run(*args, ok=True, timeout=60):
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=timeout)
    if ok and r.returncode != 0:
        raise AssertionError(f"command failed ({r.returncode}): {args}\nstdout:\n{r.stdout}\nstderr:\n{r.stderr}")
    return r


def undefined_symbols(obj_path: Path):
    r = run(NM, "-u", obj_path)
    syms = set()
    for line in r.stdout.splitlines():
        parts = line.strip().split()
        if parts:
            syms.add(parts[-1])
    return syms


class BpfProfile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="coax-bpf-")
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def write(self, name, text):
        p = self.dir / name
        p.write_text(text)
        return p

    def assert_bpf_c_clean(self, c_text: str):
        self.assertIn("#include <stddef.h>", c_text)
        self.assertIn("#include <stdint.h>", c_text)
        self.assertIn("#include <stdbool.h>", c_text)
        self.assertIn('SEC("license")', c_text)
        for hdr in FORBIDDEN_HEADERS:
            self.assertNotIn(hdr, c_text, f"forbidden libc header {hdr} in --bpf output")
        for pat in FORBIDDEN_PATTERNS:
            self.assertIsNone(re.search(pat, c_text), f"forbidden symbol matching {pat} in --bpf output")

    def test_explain_bpf_error_codes(self):
        for code in ("E0708", "E0709", "E0710", "E0711", "E0712", "E0713"):
            r = run(COMPILER, "explain", code)
            self.assertIn(code, r.stdout)

    def test_sched_ext_and_lsm_bpf_compile_to_elf64_bpf(self):
        core = self.write(
            "oa_policy_core.coax",
            """
#authority;

MAX_BUCKETS :: 16;

score_cpu :: (pid: s32, prev_cpu: s32, wake_flags: u64) -> s32 #effects(reads, traps) {
  weights: [16] s32;
  acc: s32 = 0;
  for i: 0..<MAX_BUCKETS {
    w := (cast(s32) i + 1) * 3;
    weights[i] = w;
    acc += w;
  }
  idx := cast(int) ((cast,trunc(u64) (pid + prev_cpu) ^ wake_flags) % 16);
  picked := weights[idx] / 3;
  if picked > 0 && acc > 0 {
    return prev_cpu;
  }
  return 0;
}

decide_open :: (uid: u32, flags: u32, mode: u32) -> s32 #effects(reads, traps) {
  // Deny non-root write open with restricted flag bit 0x8000.
  if uid != 0 && (flags & 0x8000) != 0 && mode == 0 {
    return -1;
  }
  return 0;
}

#test "authority policy helpers check cleanly" {
  #assert score_cpu(42, 3, 1) == 3;
  #assert decide_open(0, 0x8000, 0) == 0;
  #assert decide_open(1000, 0x8000, 0) == -1;
  #assert decide_open(1000, 0x0001, 0) == 0;
}

#forall "non-root deny policy" uid: 0..<4, flag_hi: bool {
  flags: u32 = ifx flag_hi then 0x8000 else 0x0001;
  got := decide_open(cast(u32) uid, flags, 0);
  want: s32 = ifx uid != 0 && flag_hi then -1 else 0;
  #assert got == want;
}
""",
        )
        src = self.write(
            "oa_policy.coax",
            """
#load "oa_policy_core.coax";
#bpf_license "GPL";

bpf_ktime_get_ns :: () -> u64 #foreign #bpf_helper(5) #effects(foreign, reads);
bpf_get_smp_processor_id :: () -> u32 #foreign #bpf_helper(8) #effects(foreign, reads);
bpf_get_current_uid_gid :: () -> u64 #foreign #bpf_helper(15) #effects(foreign, reads);
scx_bpf_kick_cpu :: (cpu: s32, flags: u64) #foreign #bpf_helper("kfunc") #effects(foreign, writes);

oa_select_cpu :: (pid: s32, prev_cpu: s32, wake_flags: u64) -> s32
  #bpf_sec("struct_ops/oa_select_cpu")
  #effects(reads, writes, traps)
{
  now := bpf_ktime_get_ns();
  cur := cast(s32) bpf_get_smp_processor_id();
  chosen := score_cpu(pid, prev_cpu, wake_flags ^ (now & 7));
  if chosen < 0 {
    chosen = cur;
  }
  if (wake_flags & 1) != 0 {
    scx_bpf_kick_cpu(chosen, 0);
  }
  return chosen;
}

oa_lsm_file_open :: (flags: u32, mode: u32) -> s32
  #bpf_sec("lsm/file_open")
  #effects(reads, traps)
{
  ug := bpf_get_current_uid_gid();
  uid := cast,trunc(u32) ug;
  return decide_open(uid, flags, mode);
}
""",
        )
        # #authority core passes coax test + coax check --bpf, and wrapper compiles to ELF64 BPF.
        run(COMPILER, "test", core)
        run(COMPILER, "check", src, "--bpf")

        c_text = run(COMPILER, "c", src, "--bpf").stdout
        self.assert_bpf_c_clean(c_text)
        self.assertIn('SEC("struct_ops/oa_select_cpu")', c_text)
        self.assertIn('SEC("lsm/file_open")', c_text)
        self.assertIn('char _license[] SEC("license") = "GPL";', c_text)
        self.assertIn("(uint64_t (*)(void))5", c_text)
        self.assertIn("(uint32_t (*)(void))8", c_text)
        self.assertIn("(uint64_t (*)(void))15", c_text)

        c_path = self.dir / "oa_policy.c"
        obj_path = self.dir / "oa_policy.o"
        c_path.write_text(c_text)
        run(CLANG, "-target", "bpf", "-O2", "-g", "-c", c_path, "-o", obj_path)

        hdrs = run(OBJDUMP, "-h", obj_path).stdout
        self.assertIn("elf64-bpf", hdrs)
        self.assertIn("struct_ops/oa_select_cpu", hdrs)
        self.assertIn("lsm/file_open", hdrs)
        self.assertIn("license", hdrs)
        self.assertIn(".BTF", hdrs)

        disasm = run(OBJDUMP, "-d", obj_path).stdout
        self.assertIn("call 0xf", disasm)  # bpf_get_current_uid_gid = 15
        self.assertIn("call 0x5", disasm)  # bpf_ktime_get_ns = 5
        self.assertIn("call 0x8", disasm)  # bpf_get_smp_processor_id = 8

        undef = undefined_symbols(obj_path)
        self.assertEqual(undef, {"scx_bpf_kick_cpu"}, f"unexpected undefined BPF symbols: {sorted(undef)}")

    def test_classic_helpers_only_zero_undefined_symbols_and_authority_checks(self):
        # 1. Single-file pure #authority + #bpf_sec (all hooks exercised directly by #test)
        single = self.write(
            "pure_authority_bpf.coax",
            """
#authority;
#bpf_license "GPL";

oa_lsm_pure_check :: (uid: u32, op: u32) -> s32
  #bpf_sec("lsm/pure_check")
  #effects(reads, traps)
{
  if uid == 0 || (op & 1) == 0 {
    return 0;
  }
  return -1;
}

#test "single-file authority BPF hook" {
  #assert oa_lsm_pure_check(0, 3) == 0;
  #assert oa_lsm_pure_check(1000, 2) == 0;
  #assert oa_lsm_pure_check(1000, 3) == -1;
}
""",
        )
        run(COMPILER, "test", single)
        single_c = run(COMPILER, "c", single, "--bpf").stdout
        self.assert_bpf_c_clean(single_c)
        single_c_path = self.dir / "pure_authority_bpf.c"
        single_o_path = self.dir / "pure_authority_bpf.o"
        single_c_path.write_text(single_c)
        run(CLANG, "-target", "bpf", "-O2", "-g", "-c", single_c_path, "-o", single_o_path)
        self.assertEqual(undefined_symbols(single_o_path), set())

        # 2. #authority policy module loaded by a #bpf_sec + #bpf_helper wrapper
        pure_mod = self.write(
            "lsm_core.coax",
            """
#authority;

policy_allow :: (uid: u32, gid: u32, op: u32) -> s32 #effects(reads, traps) {
  table := [8] u32.[1, 1, 0, 1, 0, 1, 1, 0];
  idx := cast(int) (op & 7);
  if uid == 0 { return 0; }
  if gid == 0 && table[idx] == 1 { return 0; }
  return -1;
}

#test "policy_allow exercises authority rules" {
  #assert policy_allow(0, 1000, 2) == 0;
  #assert policy_allow(1000, 0, 0) == 0;
  #assert policy_allow(1000, 0, 2) == -1;
  #assert policy_allow(1000, 1000, 0) == -1;
}
""",
        )
        hook_mod = self.write(
            "lsm_hook.coax",
            """
#load "lsm_core.coax";
#bpf_license "GPL";

bpf_get_current_uid_gid :: () -> u64 #foreign #bpf_helper(15) #effects(foreign, reads);

oa_lsm_task_kill :: (op: u32) -> s32
  #bpf_sec("lsm/task_kill")
  #effects(reads, traps)
{
  ug := bpf_get_current_uid_gid();
  uid := cast,trunc(u32) ug;
  gid := cast,trunc(u32) (ug >> 32);
  return policy_allow(uid, gid, op);
}
""",
        )
        run(COMPILER, "test", pure_mod)
        c_text = run(COMPILER, "c", hook_mod, "--bpf").stdout
        self.assert_bpf_c_clean(c_text)
        c_path = self.dir / "lsm_hook.c"
        obj_path = self.dir / "lsm_hook.o"
        c_path.write_text(c_text)
        run(CLANG, "-target", "bpf", "-O2", "-g", "-c", c_path, "-o", obj_path)
        self.assertEqual(undefined_symbols(obj_path), set(), "classic-helper-only BPF .o must have 0 undefined symbols")

    def test_fail_closed_traps_in_bpf_and_host_execution(self):
        src = self.write(
            "traps.coax",
            """
#bpf_license "GPL";

checked_ops :: (a: s64, b: s64, idx: s32) -> s32
  #bpf_sec("lsm/checked_ops")
  #effects(reads, traps)
{
  arr := [4] s32.[10, 20, 30, 40];
  #assert a >= 0;
  prod := a * b;
  q := prod / b;
  v := arr[cast(int) idx];
  return cast(s32) q + v;
}

checked_umul :: (a: u64, b: u64) -> u64
  #bpf_sec("lsm/checked_umul")
  #effects(reads, traps)
{
  return a * b;
}
""",
        )
        c_text = run(COMPILER, "c", src, "--bpf").stdout
        self.assert_bpf_c_clean(c_text)
        c_path = self.dir / "traps.c"
        obj_path = self.dir / "traps.o"
        c_path.write_text(c_text)
        # 1. Must compile cleanly for BPF with 0 undefined symbols (no __multi3, no signed div error, no abort).
        run(CLANG, "-target", "bpf", "-O2", "-g", "-c", c_path, "-o", obj_path)
        self.assertEqual(undefined_symbols(obj_path), set())

        # 2. Also compile on host with SEC(x)= empty and verify runtime fail-closed return -1 on every trap!
        host = self.write(
            "host_traps.c",
            """
#include <stdio.h>
#include <stdint.h>
int32_t checked_ops(int64_t a, int64_t b, int32_t idx);
uint64_t checked_umul(uint64_t a, uint64_t b);
int main(void) {
  int32_t ok = checked_ops(5, 3, 2);              // 5 + 30 = 35
  int32_t assert_fail = checked_ops(-1, 3, 0);    // #assert fail -> -1
  int32_t div_zero = checked_ops(5, 0, 0);        // div by 0 -> -1
  int32_t mul_ovf = checked_ops(INT64_MAX, 2, 0); // mul overflow -> -1
  int32_t oob = checked_ops(5, 3, 9);             // array OOB -> -1
  uint64_t u_max = checked_umul((UINT64_C(1) << 32) + 1, (UINT64_C(1) << 32) - 1); // == UINT64_MAX
  uint64_t u_ovf = checked_umul((UINT64_C(1) << 32) + 2, (UINT64_C(1) << 32) - 1); // overflow -> 0
  printf("%d %d %d %d %d %d %llu\\n", ok, assert_fail, div_zero, mul_ovf, oob,
         u_max == UINT64_MAX ? 1 : 0, (unsigned long long)u_ovf);
  return 0;
}
""",
        )
        exe = self.dir / "host_traps"
        run("cc", "-std=c11", "-O2", "-DSEC(x)=", c_path, host, "-o", exe)
        out = run(exe).stdout.strip()
        self.assertEqual(out, "35 -1 -1 -1 -1 1 0")

    def assert_bpf_refused(self, name: str, code_src: str, expected_code: str):
        p = self.write(name, code_src)
        r = run(COMPILER, "c", p, "--bpf", ok=False)
        self.assertNotEqual(r.returncode, 0, f"{name} unexpectedly passed --bpf")
        self.assertIn(f"error[{expected_code}]", r.stderr, f"{name}: expected {expected_code}, got:\n{r.stderr}")

    def test_negative_bpf_verifier_rejections(self):
        # 1. Float -> E0708
        self.assert_bpf_refused(
            "bad_float.coax",
            """
hook :: (x: f64) -> s32 #bpf_sec("lsm/f") #effects(reads) {
  _ = x;
  return 0;
}
""",
            "E0708",
        )
        # 2a. Direct recursion -> E0709
        self.assert_bpf_refused(
            "bad_direct_rec.coax",
            """
fact :: (n: s32) -> s32 #effects(traps) {
  if n <= 1 { return 1; }
  return n * fact(n - 1);
}
hook :: (n: s32) -> s32 #bpf_sec("lsm/rec") #effects(traps) {
  return fact(n);
}
""",
            "E0709",
        )
        # 2b. Mutual recursion -> E0709
        self.assert_bpf_refused(
            "bad_mutual_rec.coax",
            """
ping :: (n: s32) -> s32 #effects(traps) {
  if n <= 0 { return 0; }
  return pong(n - 1);
}
pong :: (n: s32) -> s32 #effects(traps) {
  if n <= 0 { return 1; }
  return ping(n - 1);
}
hook :: (n: s32) -> s32 #bpf_sec("lsm/mrec") #effects(traps) {
  return ping(n);
}
""",
            "E0709",
        )
        # 3a. while loop -> E0710
        self.assert_bpf_refused(
            "bad_while.coax",
            """
hook :: (n: s32) -> s32 #bpf_sec("lsm/w") #effects(traps) {
  x := n;
  while x > 0 { x -= 1; }
  return x;
}
""",
            "E0710",
        )
        # 3b. Dynamic range for loop -> E0710
        self.assert_bpf_refused(
            "bad_dyn_for.coax",
            """
hook :: (n: int) -> s32 #bpf_sec("lsm/df") #effects(traps) {
  sum: s32 = 0;
  for i: 0..<n { sum += cast,trunc(s32) i; }
  return sum;
}
""",
            "E0710",
        )
        # 3c. for-each over runtime view -> E0710
        self.assert_bpf_refused(
            "bad_view_for.coax",
            """
sum_v :: (xs: [] const u32) -> u32 #effects(reads, traps) {
  acc: u32 = 0;
  for x: xs { acc += x; }
  return acc;
}
hook :: () -> u32 #bpf_sec("lsm/vf") #effects(reads, traps) {
  a := [4] u32.[1, 2, 3, 4];
  return sum_v(a[..]);
}
""",
            "E0710",
        )
        # 4a. #transaction -> E0711
        self.assert_bpf_refused(
            "bad_tx.coax",
            """
hook :: () -> s32? #bpf_sec("lsm/tx") #effects(reads, writes, traps) {
  #transaction { return null; }
}
""",
            "E0711",
        )
        # 4b. print -> E0711
        self.assert_bpf_refused(
            "bad_print.coax",
            """
#import "Basic";
hook :: () -> s32 #bpf_sec("lsm/pr") #effects(io) {
  print("hi\\n");
  return 0;
}
""",
            "E0711",
        )
        # 4c. allocates effect -> E0711
        self.assert_bpf_refused(
            "bad_alloc.coax",
            """
hook :: () -> s32 #bpf_sec("lsm/al") #effects(allocates) {
  return 0;
}
""",
            "E0711",
        )
        # 4d. runtime string literal -> E0711
        self.assert_bpf_refused(
            "bad_string.coax",
            """
hook :: () -> s32 #bpf_sec("lsm/str") #effects(reads) {
  s := "hello";
  return cast,trunc(s32) s.count;
}
""",
            "E0711",
        )
        # 5a. Stack frame > 512 bytes directly -> E0712
        self.assert_bpf_refused(
            "bad_stack_direct.coax",
            """
hook :: () -> s32 #bpf_sec("lsm/stk") #effects(reads, traps) {
  big: [600] u8;
  return cast(s32) big[0];
}
""",
            "E0712",
        )
        # 5b. Stack frame > 512 bytes combined with inlined helper -> E0712
        self.assert_bpf_refused(
            "bad_stack_combined.coax",
            """
helper :: () -> s32 #effects(reads, traps) {
  b: [300] u8;
  return cast(s32) b[0];
}
hook :: () -> s32 #bpf_sec("lsm/stkc") #effects(reads, traps) {
  a: [300] u8;
  return cast(s32) a[0] + helper();
}
""",
            "E0712",
        )
        # 6a. Plain #foreign (not #bpf_helper) -> E0713
        self.assert_bpf_refused(
            "bad_foreign.coax",
            """
libc_exit :: (code: s32) #foreign #effects(foreign);
hook :: () -> s32 #bpf_sec("lsm/ext") #effects(foreign) {
  libc_exit(1);
  return 0;
}
""",
            "E0713",
        )
        # 6b. #bpf_helper with forbidden io effect -> E0713 (when caller allows io/foreign)
        self.assert_bpf_refused(
            "bad_helper_io.coax",
            """
bpf_bad :: () -> u64 #foreign #bpf_helper(15) #effects(foreign, io);
hook :: () -> s32 #bpf_sec("lsm/hio") #effects(reads, io, foreign) {
  _ = bpf_bad();
  return 0;
}
""",
            "E0713",
        )
        # 6b2. #bpf_helper with forbidden io effect called by pure hook -> E0941
        self.assert_bpf_refused(
            "bad_helper_uncontracted.coax",
            """
bpf_bad :: () -> u64 #foreign #bpf_helper(15) #effects(foreign, io);
hook :: () -> s32 #bpf_sec("lsm/hio2") #effects(reads) {
  _ = bpf_bad();
  return 0;
}
""",
            "E0941",
        )
        # 6c. Forbidden effect on BPF hook (all / unsafe) -> E0713
        self.assert_bpf_refused(
            "bad_effect_all.coax",
            """
hook :: () -> s32 #bpf_sec("lsm/all") #effects(all) {
  return 0;
}
""",
            "E0713",
        )
        # 6d. Uninitialized local (= ---) -> E0713 (when unsafe declared) / E0941 (when omitted)
        self.assert_bpf_refused(
            "bad_uninit.coax",
            """
hook :: () -> s32 #bpf_sec("lsm/un") #effects(reads, unsafe) {
  x: s32 = ---;
  x = 1;
  return x;
}
""",
            "E0713",
        )
        self.assert_bpf_refused(
            "bad_uninit_uncontracted.coax",
            """
hook :: () -> s32 #bpf_sec("lsm/un2") #effects(reads) {
  x: s32 = ---;
  x = 1;
  return x;
}
""",
            "E0941",
        )
        # 6e. > 5 arguments on #bpf_sec -> E0713
        self.assert_bpf_refused(
            "bad_too_many_args.coax",
            """
hook :: (a: s32, b: s32, c: s32, d: s32, e: s32, f: s32) -> s32 #bpf_sec("lsm/a6") #effects(traps) {
  return a + b + c + d + e + f;
}
""",
            "E0713",
        )


if __name__ == "__main__":
    unittest.main()
