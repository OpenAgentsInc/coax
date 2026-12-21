#!/usr/bin/env python3
# Firm reason: 2 (independent compiler, ABI, diagnostic and native/Wasm-effect oracles; no product implementation)
"""Native C11 (-O0, -O2, sanitized) and wasm32 (-O0, -O2) #export_c ABI
verification for coax/lib/fuzzy/fuzzy.coax and coax/lib/sim/fault.coax.
"""
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
COMPILER = Path(os.environ.get("COAX_TEST_COMPILER", ROOT / "coax/bin/coax")).resolve()
CC = os.environ.get("COAX_NATIVE_CC", "/usr/bin/clang" if platform.system() == "Darwin" else "cc")

HOST_C = r"""
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "fuzzy.h"
#include "fault.h"

int main(void) {
  int32_t scratch[2048];
  int32_t pos[8];

  const uint8_t hay[] = "src/core/FuzzyRanker.coax";
  const uint8_t ndl_smart[] = "fzyrnk";
  const uint8_t ndl_upper[] = "FzyRnk";
  const uint8_t ndl_bad[] = "FZYRNK";

  coax_rv_u8 v_hay = {hay, (int64_t)(sizeof(hay) - 1)};
  coax_rv_u8 v_smart = {ndl_smart, (int64_t)(sizeof(ndl_smart) - 1)};
  coax_rv_u8 v_upper = {ndl_upper, (int64_t)(sizeof(ndl_upper) - 1)};
  coax_rv_u8 v_bad = {ndl_bad, (int64_t)(sizeof(ndl_bad) - 1)};
  coax_v_s32 v_scratch = {scratch, 2048};

  int32_t s0 = fuzzy_c_score(v_hay, v_smart, 0, v_scratch);
  int32_t s1 = fuzzy_c_score(v_hay, v_upper, 0, v_scratch);
  int32_t s2 = fuzzy_c_score(v_hay, v_bad, 0, v_scratch);
  int32_t s3 = fuzzy_c_score(v_hay, v_bad, 2, v_scratch);
  if (s0 <= 0 || s1 != s0 || s2 != -1000000000 || s3 != s0) {
    fprintf(stderr, "score mismatch: %d %d %d %d\n", s0, s1, s2, s3);
    return 1;
  }

  const uint8_t tie_hay[] = "axxxxb/ab";
  const uint8_t tie_ndl[] = "ab";
  coax_rv_u8 v_tie_hay = {tie_hay, 9};
  coax_rv_u8 v_tie_ndl = {tie_ndl, 2};
  coax_v_s32 v_pos = {pos, 2};
  int32_t sp = fuzzy_c_match_positions(v_tie_hay, v_tie_ndl, 0, v_scratch, v_pos);
  if (sp != 50 || pos[0] != 7 || pos[1] != 8) {
    fprintf(stderr, "positions mismatch: %d [%d, %d]\n", sp, pos[0], pos[1]);
    return 2;
  }

  const uint8_t query[] = "^src 'core/ .coax$ !legacy !'zzz fzy";
  coax_rv_u8 v_query = {query, (int64_t)(sizeof(query) - 1)};
  int32_t sq = fuzzy_c_query_score(v_hay, v_query, 0, v_scratch);
  if (sq <= 0) {
    fprintf(stderr, "query score failed: %d\n", sq);
    return 3;
  }

  /* Flat packed candidate buffer:
     0: "zzzz_ab_long" (off 0,  len 12, score 48)
     1: "xxxx_ab"      (off 12, len 7,  score 48 -> beats 0 by shorter length)
     2: "yyyy_ab"      (off 19, len 7,  score 48 -> after 1 by original index)
     3: "ab_prefix"    (off 26, len 9,  score 52 -> #1)
     4: "skip_me"      (off 35, len 7,  no match)
  */
  const uint8_t flat_buf[] = "zzzz_ab_longxxxx_abyyyy_abab_prefixskip_me";
  const int32_t offs[5] = {0, 12, 19, 26, 35};
  const int32_t lens[5] = {12, 7, 7, 9, 7};
  int32_t out_idx[5] = {0};
  int32_t out_sc[5] = {0};

  coax_rv_u8 v_flat = {flat_buf, (int64_t)(sizeof(flat_buf) - 1)};
  coax_rv_s32 v_offs = {offs, 5};
  coax_rv_s32 v_lens = {lens, 5};
  coax_v_s32 v_idx = {out_idx, 5};
  coax_v_s32 v_sc = {out_sc, 5};

  int32_t ranked_n = fuzzy_rank_flat(v_flat, v_offs, v_lens, v_tie_ndl, 0, v_scratch, v_idx, v_sc);
  if (ranked_n != 4 ||
      out_idx[0] != 3 || out_sc[0] != 52 ||
      out_idx[1] != 1 || out_sc[1] != 48 ||
      out_idx[2] != 2 || out_sc[2] != 48 ||
      out_idx[3] != 0 || out_sc[3] != 48) {
    fprintf(stderr, "rank_flat mismatch: n=%d [%d,%d,%d,%d]\n",
            ranked_n, out_idx[0], out_idx[1], out_idx[2], out_idx[3]);
    return 4;
  }

  /* Deterministic fault schedule & budget deadline sweep */
  coax_t_FaultSchedule sched;
  memset(&sched, 0, sizeof(sched));
  coax_v_t_FaultSchedule v_sched = {&sched, 1};
  coax_rv_t_FaultSchedule rv_sched = {&sched, 1};

  if (!fault_init(v_sched, 0, 901, 15)) {
    return 5;
  }
  for (int i = 0; i < 3; i++) {
    if (fault_step(v_sched) != 0) return 6;
    if (!fault_budget_take(v_sched, 5)) return 7;
  }
  if (!fault_exhausted(rv_sched) || fault_budget_take(v_sched, 1)) {
    return 8;
  }
  int64_t observed = sched.step_count;
  if (observed != 3) return 9;

  int64_t swept = 0;
  while (fault_next_sweep_step(v_sched, observed)) {
    swept++;
    int64_t fired_at = 0;
    for (int64_t step = 1; step <= observed; step++) {
      int64_t rc = fault_step(v_sched);
      if (rc != 0) {
        if (rc != 901 || fired_at != 0) return 10;
        fired_at = step;
        break;
      }
    }
    if (fired_at != swept || !fault_exhausted(rv_sched) || sched.triggered_count != 1) {
      return 11;
    }
  }
  if (swept != 3 || sched.fail_at_step != 0 || sched.step_count != 0) {
    return 12;
  }
  if (!fault_reset_for_step(v_sched, 2) || sched.fail_at_step != 2) {
    return 13;
  }

  printf("fuzzy_sim_abi: s0=%d sp=%d sq=%d ranked=%d[%d,%d,%d,%d] swept=%" PRId64 "\n",
         s0, sp, sq, ranked_n, out_idx[0], out_idx[1], out_idx[2], out_idx[3], swept);
  return 0;
}
"""

WASI_RUNNER_JS = r"""
const fs = require("fs");
const { WASI } = require("wasi");
const wasi = new WASI({ version: "preview1", args: ["abi.wasm"] });
const bytes = fs.readFileSync(process.argv[1]);
const mod = new WebAssembly.Module(bytes);
const inst = new WebAssembly.Instance(mod, wasi.getImportObject());
wasi.start(inst);
"""


class FuzzySimAbiTests(unittest.TestCase):
    def run_checked(self, args, **kwargs):
        env = {
            **os.environ,
            "COAX_JOBS_QUIET": "1",
            "ASAN_OPTIONS": "detect_leaks=0:halt_on_error=1",
            "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1",
        }
        if "env" in kwargs:
            env.update(kwargs.pop("env"))
        proc = subprocess.run(
            [str(a) for a in args],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=180,
            env=env,
            **kwargs,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[:2000])
        return proc

    def emit_units(self, folder: Path):
        fuzzy_src = ROOT / "coax/lib/fuzzy/fuzzy.coax"
        fault_src = ROOT / "coax/lib/sim/fault.coax"

        fuzzy_h = folder / "fuzzy.h"
        fault_h = folder / "fault.h"
        fuzzy_c = folder / "fuzzy.c"
        fault_c = folder / "fault.c"

        r_fuzzy = self.run_checked([COMPILER, "c", fuzzy_src, "--library", "--header", fuzzy_h])
        fuzzy_c.write_text(r_fuzzy.stdout)
        r_fuzzy_hdr = self.run_checked([COMPILER, "header", fuzzy_src, "-o", folder / "fuzzy-standalone.h"])
        self.assertEqual(fuzzy_h.read_text(), (folder / "fuzzy-standalone.h").read_text())

        r_fault = self.run_checked([COMPILER, "c", fault_src, "--library", "--header", fault_h])
        fault_c.write_text(r_fault.stdout)
        r_fault_hdr = self.run_checked([COMPILER, "header", fault_src, "-o", folder / "fault-standalone.h"])
        self.assertEqual(fault_h.read_text(), (folder / "fault-standalone.h").read_text())

        host_c = folder / "host.c"
        host_c.write_text(HOST_C)
        return fuzzy_c, fault_c, host_c

    def resolve_wasm_toolchain(self):
        probe = subprocess.run(
            [
                "bash",
                "-c",
                'source "$1" && printf "%s\\n%s\\n%s\\n" "$COAXIAL_CLANG" "$COAXIAL_SYSROOT" "$COAXIAL_RESOURCES"',
                "--",
                str(ROOT / "coax/web/toolchain.sh"),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        if probe.returncode != 0:
            return None
        lines = probe.stdout.strip().splitlines()
        if len(lines) != 3 or not Path(lines[0]).is_file() or not Path(lines[1]).is_dir():
            return None
        return lines[0], lines[1], lines[2]

    def test_native_c11_and_wasm32_lockstep_o0_and_o2(self):
        with tempfile.TemporaryDirectory(prefix="coax-fuzzy-sim-abi-") as tmp:
            folder = Path(tmp)
            fuzzy_c, fault_c, host_c = self.emit_units(folder)

            outputs = {}
            native_modes = [
                ("c11_o0", ["-O0", "-g"]),
                ("c11_o2", ["-O2"]),
                ("c11_sanitized", ["-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]),
            ]
            for name, flags in native_modes:
                exe = folder / name
                self.run_checked(
                    [
                        CC,
                        "-std=c11",
                        "-pedantic-errors",
                        *flags,
                        "-ffp-contract=off",
                        "-fno-fast-math",
                        "-I" + str(folder),
                        fuzzy_c,
                        fault_c,
                        host_c,
                        "-lm",
                        "-o",
                        exe,
                    ]
                )
                run = self.run_checked([exe])
                self.assertEqual(run.stderr, "")
                self.assertIn("fuzzy_sim_abi:", run.stdout)
                self.assertIn("ranked=4[3,1,2,0] swept=3", run.stdout)
                outputs[name] = run.stdout

            self.assertEqual(outputs["c11_o0"], outputs["c11_o2"])
            self.assertEqual(outputs["c11_o0"], outputs["c11_sanitized"])

            wasm_tc = self.resolve_wasm_toolchain()
            node_bin = shutil.which("node")
            if wasm_tc is not None and node_bin is not None:
                wasm_clang, wasm_sysroot, wasm_resources = wasm_tc
                wasm_env = dict(os.environ)
                if Path("/opt/homebrew/opt/lld/bin").is_dir():
                    wasm_env["PATH"] = "/opt/homebrew/opt/lld/bin:" + wasm_env.get("PATH", "")
                for name, opt in [("wasm32_o0", "-O0"), ("wasm32_o2", "-O2")]:
                    wasm_out = folder / f"{name}.wasm"
                    self.run_checked(
                        [
                            wasm_clang,
                            "--target=wasm32-wasip1",
                            f"--sysroot={wasm_sysroot}",
                            f"-resource-dir={wasm_resources}",
                            "-std=c11",
                            opt,
                            "-ffp-contract=off",
                            "-fno-fast-math",
                            "-I" + str(folder),
                            fuzzy_c,
                            fault_c,
                            host_c,
                            "-o",
                            wasm_out,
                        ],
                        env=wasm_env,
                    )
                    run_wasm = self.run_checked(
                        [node_bin, "--no-warnings", "-e", WASI_RUNNER_JS, wasm_out]
                    )
                    self.assertEqual(run_wasm.stderr, "")
                    self.assertEqual(run_wasm.stdout, outputs["c11_o0"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
