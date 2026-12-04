#!/usr/bin/env python3
# Firm reason: 2 (independent compiler, freestanding ABI, symbol and diagnostic oracle; no product implementation)
"""Verify `coax c --freestanding` and `--no-float` emit zero-libc ISO C11."""
import math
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
CLANG = LLVM_CLANG if Path(LLVM_CLANG).is_file() else (shutil.which("clang") or "cc")
NM = LLVM_NM if Path(LLVM_NM).is_file() else (shutil.which("llvm-nm") or shutil.which("nm") or "nm")

FORBIDDEN_HEADERS = ("<stdio.h>", "<stdlib.h>", "<string.h>", "<math.h>")
FORBIDDEN_CALLS = (
    r"\bfprintf\s*\(",
    r"\bprintf\s*\(",
    r"\bfwrite\s*\(",
    r"\bfputs\s*\(",
    r"\bfputc\s*\(",
    r"\bfflush\s*\(",
    r"\babort\s*\(",
    r"\bmalloc\s*\(",
    r"\bfree\s*\(",
    r"\bmemcmp\s*\(",
    r"\bmemcpy\s*\(",
    r"\bmemset\s*\(",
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
        if not parts:
            continue
        # Format is either "U sym" or "<addr> U sym" or just "sym"
        sym = parts[-1]
        if sym.startswith("_") and not sym.startswith("__"):
            # Mach-O/COFF leading underscore only if not ELF; ELF x86_64-unknown-none-elf has no leading underscore.
            pass
        syms.add(sym)
    return syms


class FreestandingProfile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="coax-freestanding-")
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def write(self, name, text):
        p = self.dir / name
        p.write_text(text)
        return p

    def assert_freestanding_clean(self, c_text: str):
        self.assertIn("#include <stddef.h>", c_text)
        self.assertIn("#include <stdint.h>", c_text)
        self.assertIn("#include <stdbool.h>", c_text)
        self.assertIn("extern COAX_NORETURN void coax_os_trap(const char *file, int32_t line, const char *what);", c_text)
        for hdr in FORBIDDEN_HEADERS:
            self.assertNotIn(hdr, c_text, f"forbidden header {hdr} found in freestanding output")
        for pat in FORBIDDEN_CALLS:
            self.assertIsNone(re.search(pat, c_text), f"forbidden libc call matching {pat} found in freestanding output")

    def test_no_float_freestanding_elf_zero_libc_symbols(self):
        self.write(
            "helper.coax",
            """
BigState :: struct {
  tag: u32 = 42;
  buf: [4096] u8;
}
helper_check :: (s: string, xs: [] const u32, idx: int) -> u32 {
  if s == "ok" {
    return xs[idx];
  }
  return 0;
}
""",
        )
        src = self.write(
            "kernel.coax",
            """
#load "helper.coax";
host_emit :: (v: u64) #foreign #effects(foreign);

reset_big :: (st: [] BigState) #export_c #effects(all) {
  st[0] = BigState.{ tag = 99 };
}

bare_entry :: (xs: [] const u32, idx: int) -> u32 #export_c #effects(all) {
  scratch: [512] u8;
  scratch[0] = 1;
  v := helper_check("ok", xs, idx) + cast(u32)scratch[0];
  host_emit(cast(u64)v);
  return v + 1;
}

#test "helper_check works in evaluator" {
  arr: [3] u32 = [3] u32.[10, 20, 30];
  #assert helper_check("ok", arr[..], 1) == 20;
}
""",
        )
        # Ensure normal coax test still passes on freestanding files.
        run(COMPILER, "test", src)

        hdr = self.dir / "kernel.h"
        res = run(COMPILER, "c", src, "--freestanding", "--no-float", "--header", hdr)
        c_text = res.stdout
        self.assert_freestanding_clean(c_text)
        self.assertNotIn("coax_ftoi_s", c_text)
        self.assertNotIn("coax_f64_bits", c_text)
        self.assertNotIn("coax_to_f32", c_text)
        self.assertIn("coax_os_trap(coax_path_for(line), coax_line_for(line), what);", c_text)

        c_path = self.dir / "kernel.c"
        c_path.write_text(c_text)
        for opt in ("-O0", "-O2"):
            obj = self.dir / f"kernel{opt}.o"
            run(
                CLANG,
                "-target", "x86_64-unknown-none-elf",
                "-std=c11",
                "-ffreestanding",
                "-fno-stack-protector",
                "-mno-red-zone",
                "-mno-sse",
                "-mno-sse2",
                "-mgeneral-regs-only",
                "-nostdlib",
                opt,
                "-c", c_path,
                "-o", obj,
            )
            undef = undefined_symbols(obj)
            allowed = {"coax_os_trap", "host_emit"}
            self.assertTrue(undef.issubset(allowed), f"unexpected undefined symbols at {opt}: {sorted(undef - allowed)}")
            self.assertIn("coax_os_trap", undef)
            self.assertIn("host_emit", undef)

    def test_float_strict_math_freestanding_zero_libm_symbols(self):
        src = self.write(
            "math_kernel.coax",
            """
compute_math :: (x: f64, y: f32) -> f64 #export_c #effects(all) {
  a := sin(x) + cos(x) + exp(x * 0.25) + log(x + 2.0);
  b := sqrt(x + 4.0) + floor(x) + abs(-x) + tan(x * 0.5);
  c := cast(f64)(sin(y) + sqrt(y + 1.0f32) + floor(y) + abs(-y));
  return a + b + c;
}
""",
        )
        res = run(COMPILER, "c", src, "--freestanding")
        c_text = res.stdout
        self.assert_freestanding_clean(c_text)
        self.assertIn("coax_sm_sin", c_text)
        self.assertIn("coax_fs_sqrt", c_text)
        self.assertIn("coax_fs_floor", c_text)
        self.assertIn("coax_fs_fabs", c_text)

        c_path = self.dir / "math_kernel.c"
        c_path.write_text(c_text)
        obj = self.dir / "math_kernel.o"
        run(
            CLANG,
            "-target", "x86_64-unknown-none-elf",
            "-std=c11",
            "-ffreestanding",
            "-fno-stack-protector",
            "-mno-red-zone",
            "-nostdlib",
            "-O2",
            "-c", c_path,
            "-o", obj,
        )
        undef = undefined_symbols(obj)
        self.assertTrue(undef.issubset({"coax_os_trap"}), f"unexpected undefined libm/libc symbols: {sorted(undef)}")

        # Also compile and run on host WITHOUT -lm to verify actual math accuracy & coax_os_trap hook.
        host = self.write(
            "host_math.c",
            """
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
double compute_math(double x, float y);
_Noreturn void coax_os_trap(const char *file, int32_t line, const char *what) {
  fprintf(stderr, "TRAP %s:%d: %s\\n", file, line, what);
  exit(99);
}
int main(void) {
  double r = compute_math(0.5, 0.25f);
  printf("%.12f\\n", r);
  return 0;
}
""",
        )
        exe = self.dir / "host_math"
        run("cc", "-std=c11", "-O2", c_path, host, "-o", exe)
        got = float(run(exe).stdout.strip())
        x, y = 0.5, 0.25
        expected = (
            math.sin(x) + math.cos(x) + math.exp(x * 0.25) + math.log(x + 2.0)
            + math.sqrt(x + 4.0) + math.floor(x) + abs(-x) + math.tan(x * 0.5)
            + math.sin(y) + math.sqrt(y + 1.0) + math.floor(y) + abs(-y)
        )
        self.assertAlmostEqual(got, expected, places=6)

    def test_freestanding_trap_calls_coax_os_trap_with_file_line_reason(self):
        src = self.write(
            "trap_case.coax",
            """
oob :: (i: int) -> u8 #export_c #effects(all) {
  arr: [4] u8 = [4] u8.[1, 2, 3, 4];
  return arr[i];
}
""",
        )
        c_path = self.dir / "trap_case.c"
        c_path.write_text(run(COMPILER, "c", src, "--freestanding", "--no-float").stdout)
        host = self.write(
            "trap_host.c",
            """
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
uint8_t oob(int64_t i);
_Noreturn void coax_os_trap(const char *file, int32_t line, const char *what) {
  printf("COAX_TRAP %s:%d: %s\\n", file, line, what);
  exit(42);
}
int main(void) {
  (void)oob(9);
  return 0;
}
""",
        )
        exe = self.dir / "trap_exe"
        run("cc", "-std=c11", "-O1", c_path, host, "-o", exe)
        r = run(exe, ok=False)
        self.assertEqual(r.returncode, 42, r.stdout + r.stderr)
        self.assertIn("COAX_TRAP ", r.stdout)
        self.assertIn("trap_case.coax:4: index out of bounds", r.stdout)

    def test_refuses_print_transaction_and_no_float(self):
        p_print = self.write(
            "has_print.coax",
            """
#import "Basic";
say :: () #export_c #effects(all) {
  print("hello\\n");
}
""",
        )
        r = run(COMPILER, "c", p_print, "--freestanding", ok=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("error[E0708]", r.stderr)
        self.assertIn("print", r.stderr)

        p_tx = self.write(
            "has_tx.coax",
            """
bump :: (xs: [] int) -> int? #export_c #effects(all) {
  #transaction {
    xs[0] = 7;
    return null;
  }
}
""",
        )
        r = run(COMPILER, "c", p_tx, "--freestanding", ok=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("error[E0708]", r.stderr)
        self.assertIn("#transaction", r.stderr)

        for name, body in (
            ("f64_param.coax", "f :: (x: f64) -> int #export_c #effects(all) { return 0; }\n"),
            ("f32_lit.coax", "f :: () -> int #export_c #effects(all) { x := 1.5f32; _ = x; return 0; }\n"),
            ("f32_struct.coax", "S :: struct { x: f32; }\nf :: () -> int #export_c #effects(all) { return 0; }\n"),
            ("f64_const.coax", "K :: 3.14;\nf :: () -> int #export_c #effects(all) { return 0; }\n"),
        ):
            p = self.write(name, body)
            r = run(COMPILER, "c", p, "--freestanding", "--no-float", ok=False)
            self.assertNotEqual(r.returncode, 0, name)
            self.assertIn("error[E0708]", r.stderr, name)
            self.assertIn("--no-float", r.stderr, name)

        # --no-float without --freestanding is refused cleanly.
        p_ok = self.write("ok_int.coax", "f :: (x: int) -> int #export_c #effects(all) { return x + 1; }\n")
        r = run(COMPILER, "c", p_ok, "--no-float", ok=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--no-float requires --freestanding", r.stderr)


if __name__ == "__main__":
    unittest.main()
