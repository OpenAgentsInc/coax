#!/usr/bin/env python3
# Firm reason: 2 (independent C11 pthread/TSan execution, multi-worker determinism, and E0955-E0957 lock-DAG oracle; no product implementation)
"""Verify disjoint-slice parallel_for (R15, E0955, TSan, --workers 1,2,4,8) and call-DAG lock levels (E0956-E0957, #31)."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COMPILER = Path(os.environ.get("COAX_TEST_COMPILER", ROOT / "coax/bin/coax")).resolve()
PARALLEL_LIB = ROOT / "coax/lib/sync/parallel.coax"
MUTEX_LIB = ROOT / "coax/lib/sync/mutex.coax"


def has_clang_tsan() -> bool:
    if not shutil.which("clang"):
        return False
    with tempfile.TemporaryDirectory() as d:
        c = Path(d) / "p.c"
        exe = Path(d) / "p"
        c.write_text("int main(void) { return 0; }\n")
        r = subprocess.run(["clang", "-fsanitize=thread", "-pthread", str(c), "-o", str(exe)], capture_output=True)
        return r.returncode == 0


class ConcurrencyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="coax-concurrency-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)

    def run_coax(self, args, source: str, fname="case.coax", env_extra=None):
        p = self.work / fname
        p.write_text(source)
        env = dict(os.environ)
        env.setdefault("COAX_SERVE", "0")
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [str(COMPILER), *args, str(p)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            env=env,
            timeout=90,
        )

    def test_parallel_for_pthreads_tsan_workers_and_stack_bound(self):
        src = f'''#load "{PARALLEL_LIB}";

render_tile :: (scene: [] const f64, bias: f64, tile_idx: int, tile_out: [] f64)
  #effects(computes, reads, writes, traps) #stack_bound(4096)
{{
  for k: 0..<tile_out.count {{
    s := scene[(tile_idx + k) % scene.count];
    tile_out[k] = s * 1.75 - bias + (cast(f64) tile_idx) * 0.125 + (cast(f64) k) * 0.5;
  }}
}}

run_pipeline :: (scene: [] const f64, out: [] f64, tiles: int)
  #effects(computes, reads, writes, traps)
{{
  halves := split_at_mut(out, out.count / 2);
  parallel_for(0..<tiles, halves.left, (t_idx: int, chunk: [] f64) #effects(computes, reads, writes, traps) #stack_bound(16384) {{
    render_tile(scene, 0.25, t_idx, chunk);
  }});
  parallel_for(0..<tiles, halves.right, (t_idx: int, chunk: [] f64) #effects(computes, reads, writes, traps) #stack_bound(16384) {{
    render_tile(scene, -0.75, t_idx + 10, chunk);
  }});
}}

#test "pipeline_determinism" {{
  scene := [5] f64.[1.5, -2.25, 0.0, 4.125, -0.5];
  out: [37] f64;
  run_pipeline(scene[..], out[..], 7);
  #assert out[0] == 1.5 * 1.75 - 0.25;
  #assert out[18] == 1.5 * 1.75 + 0.75 + 10.0 * 0.125;
}}

main :: () #effects(io, computes, reads, writes, traps) {{
  scene := [5] f64.[1.5, -2.25, 0.0, 4.125, -0.5];
  out: [65] f64;
  run_pipeline(scene[..], out[..], 9);
  for i: 0..<out.count {{
    print("%\\n", f64_bits(out[i]));
  }}
}}
'''
        # 1. Built-in multi-worker + reverse-replay determinism oracle
        rt = self.run_coax(["test", "--workers", "1,2,4,8"], src)
        self.assertEqual(rt.returncode, 0, rt.stderr)

        # 2. Native coax build (-pthread + #stack_bound verification) across 1, 2, 4, 8 OS threads
        exe = self.work / "pipeline.bin"
        rb = self.run_coax(["build", "-o", str(exe), "--keep-c"], src)
        self.assertEqual(rb.returncode, 0, rb.stderr)
        c_code = Path(str(exe) + ".c").read_text()
        self.assertIn("pthread_attr_setstacksize", c_code)
        self.assertIn("INT64_C(16384)", c_code)

        native_outputs = []
        for w in ("1", "2", "4", "8"):
            rn = subprocess.run([str(exe)], capture_output=True, text=True, env={**os.environ, "COAX_WORKERS": w}, timeout=30)
            self.assertEqual(rn.returncode, 0, rn.stderr)
            native_outputs.append(rn.stdout)
        self.assertEqual(len(set(native_outputs)), 1, "native outputs differed across worker counts")

        # 3. ThreadSanitizer (-fsanitize=thread) execution across 1, 2, 4, 8 OS threads
        if has_clang_tsan():
            tsan_exe = self.work / "pipeline.tsan"
            rc_tsan = subprocess.run(
                ["clang", "-std=c11", "-O1", "-fsanitize=thread", "-pthread", str(exe) + ".c", "-lm", "-o", str(tsan_exe)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(rc_tsan.returncode, 0, rc_tsan.stderr)
            for w in ("1", "2", "4", "8"):
                rts = subprocess.run([str(tsan_exe)], capture_output=True, text=True, env={**os.environ, "COAX_WORKERS": w}, timeout=30)
                self.assertEqual(rts.returncode, 0, rts.stderr)
                self.assertNotIn("WARNING: ThreadSanitizer", rts.stderr)
                self.assertEqual(rts.stdout, native_outputs[0])

        # 4. Undersized #stack_bound(64) on worker allocating 4096 B stack frame is refused with E0949
        bad_sb = """
work :: (out: [] u8) #effects(computes, reads, writes, traps) {
  parallel_for(0..<2, out, (idx: int, chunk: [] u8) #effects(computes, reads, writes, traps) #stack_bound(64) {
    big: [4096] u8;
    big[idx] = 1;
    if chunk.count > 0 { chunk[0] = big[idx]; }
  });
}
main :: () { buf: [8] u8; work(buf[..]); }
"""
        rsb = self.run_coax(["build", "-o", str(self.work / "bad_sb.bin")], bad_sb, fname="bad_sb.coax")
        self.assertNotEqual(rsb.returncode, 0)
        self.assertIn("E0949", rsb.stderr)

    def test_e0955_refuses_mutable_captures_aliasing_and_effects(self):
        cases = [
            # 1. Capturing aliased writable slice
            (
                "writable shared state 'shared_mut'",
                """
                bad :: (out: [] f32, shared_mut: [] f32) #effects(computes, reads, writes, traps) {
                  parallel_for(0..<2, out, (i: int, chunk: [] f32) {
                    if chunk.count > 0 { chunk[0] = shared_mut[i]; }
                  });
                }
                main :: () {}
                """,
            ),
            # 2. Accessing partitioned output slice directly instead of chunk
            (
                "accesses partitioned output 'out' directly",
                """
                bad :: (out: [] f32) #effects(computes, reads, writes, traps) {
                  parallel_for(0..<2, out, (i: int, chunk: [] f32) {
                    _ := chunk.count;
                    out[i] = 1.0f32;
                  });
                }
                main :: () {}
                """,
            ),
            # 3. Mutating outer local variable
            (
                "mutates outer variable 'acc'",
                """
                bad :: (out: [] s64) #effects(computes, reads, writes, traps) {
                  acc: s64 = 0;
                  parallel_for(0..<2, out, (i: int, chunk: [] s64) {
                    acc += cast(s64) i;
                    if chunk.count > 0 { chunk[0] = 1; }
                  });
                }
                main :: () {}
                """,
            ),
            # 4. Disallowed I/O effect inside worker
            (
                "disallowed effect",
                """
                bad :: (out: [] s64) #effects(io, computes, reads, writes, traps) {
                  parallel_for(0..<2, out, (i: int, chunk: [] s64) {
                    _ := chunk.count;
                    print("%\\n", i);
                  });
                }
                main :: () {}
                """,
            ),
            # 5. Disallowed #foreign / clock callee inside worker
            (
                "disallowed effect",
                """
                ext_tick :: () -> u64 #foreign #effects(foreign, clock);
                bad :: (out: [] u64) #effects(foreign, clock, computes, reads, writes, traps) {
                  parallel_for(0..<2, out, (i: int, chunk: [] u64) {
                    _ := i;
                    if chunk.count > 0 { chunk[0] = ext_tick(); }
                  });
                }
                main :: () {}
                """,
            ),
        ]
        for idx, (needle, code) in enumerate(cases):
            r = self.run_coax(["check"], code, fname=f"e0955_{idx}.coax")
            self.assertNotEqual(r.returncode, 0, f"case {idx} unexpectedly passed")
            self.assertIn("E0955", r.stderr)
            self.assertIn(needle, r.stderr)

    def test_mutex_lock_levels_e0956_e0957_and_manifests(self):
        # 1. Valid ascending lock order (10 -> 20) + bounded #decreases while + JSON manifests
        valid_src = f'''#load "{MUTEX_LIB}";
Acct :: struct {{ bal: s64; }}
Audit :: struct {{ count: s64; }}

step_audit :: (audit: [] Mutex(Audit, 20), delta: s64) #effects(computes, reads, writes, traps) {{
  ga := lock(audit);
  defer unlock(audit, ga);
  rem: int = 3;
  while rem > 0 #decreases(rem) {{
    rem -= 1;
  }}
  cur := guard_peek(audit, ga);
  guard_write(audit, ga, Audit.{{ count = cur.count + delta }});
}}

proc_a :: (acct: [] Mutex(Acct, 10), audit: [] Mutex(Audit, 20)) #export_c #effects(computes, reads, writes, traps) {{
  g10 := lock(acct);
  defer unlock(acct, g10);
  step_audit(audit, 1);
}}
#test "exercise_proc_a" {{
  a: [1] Mutex(Acct, 10);
  b: [1] Mutex(Audit, 20);
  proc_a(a[..], b[..]);
  #assert b[0].state.count == 1 && !a[0].locked && !b[0].locked;
}}
main :: () {{}}
'''
        rc_ok = self.run_coax(["check"], valid_src, fname="locks_ok.coax")
        self.assertEqual(rc_ok.returncode, 0, rc_ok.stderr)

        re_eff = self.run_coax(["deps", "--effects", "--proc", "proc_a"], valid_src, fname="locks_eff.coax")
        self.assertEqual(re_eff.returncode, 0, re_eff.stderr)
        eff_doc = json.loads(re_eff.stdout)
        self.assertEqual(eff_doc["procedures"][0]["min_acquired_lock_level"], 10)
        self.assertEqual(len(eff_doc["procedures"][0]["held_lock_intervals"]), 1)
        self.assertEqual(eff_doc["procedures"][0]["held_lock_intervals"][0]["level"], 10)

        re_tr = self.run_coax(["deps", "--trust", "--proc", "proc_a"], valid_src, fname="locks_tr.coax")
        self.assertEqual(re_tr.returncode, 0, re_tr.stderr)
        tr_doc = json.loads(re_tr.stdout)
        self.assertEqual(tr_doc["roots"][0]["min_acquired_lock_level"], 10)

        # 2. E0956: direct self-locking (10 -> 10) and cross-procedure lock-order cycle (20 -> helper acquiring 10)
        self_lock = f'''#load "{MUTEX_LIB}";
bad_self :: (m: [] Mutex(s64, 10)) #effects(computes, reads, writes, traps) {{
  g1 := lock(m);
  defer unlock(m, g1);
  g2 := lock(m);
  unlock(m, g2);
}}
main :: () {{}}
'''
        r_self = self.run_coax(["check"], self_lock, fname="self_lock.coax")
        self.assertNotEqual(r_self.returncode, 0)
        self.assertIn("E0956", r_self.stderr)
        self.assertIn("re-entrant self-deadlock", r_self.stderr)

        cycle_src = f'''#load "{MUTEX_LIB}";
acquire_low :: (m10: [] Mutex(s64, 10)) #effects(computes, reads, writes, traps) {{
  g10 := lock(m10);
  unlock(m10, g10);
}}
proc_a :: (m10: [] Mutex(s64, 10), m20: [] Mutex(s64, 20)) #effects(computes, reads, writes, traps) {{
  g10 := lock(m10);
  defer unlock(m10, g10);
  g20 := lock(m20);
  unlock(m20, g20);
}}
proc_b :: (m10: [] Mutex(s64, 10), m20: [] Mutex(s64, 20)) #effects(computes, reads, writes, traps) {{
  g20 := lock(m20);
  defer unlock(m20, g20);
  acquire_low(m10);
}}
main :: () {{}}
'''
        r_cyc = self.run_coax(["check"], cycle_src, fname="cycle_lock.coax")
        self.assertNotEqual(r_cyc.returncode, 0)
        self.assertIn("E0956", r_cyc.stderr)
        self.assertIn("proc_b -> acquire_low -> lock(", r_cyc.stderr)

        # 3. E0957: guard across return, unbounded while, blocking io, and suspends
        e0957_cases = [
            f'#load "{MUTEX_LIB}";\nleak :: (m: [] Mutex(s64, 10)) -> MutexGuard(s64, 10) #effects(reads, writes, traps) {{ return lock(m); }}\nmain :: () {{}}\n',
            f'#load "{MUTEX_LIB}";\nunb :: (m: [] Mutex(s64, 10), flag: bool) #effects(reads, writes, traps) {{ g := lock(m); defer unlock(m, g); while flag {{ break; }} }}\nmain :: () {{}}\n',
            f'#load "{MUTEX_LIB}";\nio_hold :: (m: [] Mutex(s64, 10)) #effects(io, reads, writes, traps) {{ g := lock(m); defer unlock(m, g); print("held\\n"); }}\nmain :: () {{}}\n',
            f'#load "{MUTEX_LIB}";\nyield_fn :: () #foreign #effects(foreign, suspends);\nsusp_hold :: (m: [] Mutex(s64, 10)) #effects(foreign, suspends, reads, writes, traps) {{ g := lock(m); defer unlock(m, g); yield_fn(); }}\nmain :: () {{}}\n',
        ]
        for idx, csrc in enumerate(e0957_cases):
            r57 = self.run_coax(["check"], csrc, fname=f"e0957_{idx}.coax")
            self.assertNotEqual(r57.returncode, 0, f"e0957 case {idx} unexpectedly passed")
            self.assertIn("E0957", r57.stderr)


if __name__ == "__main__":
    unittest.main()
