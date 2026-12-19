#!/usr/bin/env python3
# Firm reason: 2 (test harness: independent JSON schema, -fstack-usage parser and call-DAG stack-bound oracle for coax.stack.v1 and #stack_bound)
"""Focused CLI, schema, determinism, generic/defer frame attribution and E0949 refusal checks for `coax deps --stack` and `#stack_bound(bytes)`."""

from pathlib import Path
import hashlib
import json
import os
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
COMPILER = Path(os.environ.get("COAX_TEST_COMPILER", ROOT / "coax/bin/coax")).resolve()


def command(args, env=None):
    run_env = {
        **os.environ,
        "COAX_JOBS_QUIET": "1",
        "ASAN_OPTIONS": "detect_leaks=0:halt_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    }
    if env is not None:
        run_env.update(env)
    return subprocess.run(
        [str(x) for x in args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=180,
        env=run_env,
    )


class StackBoundTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="coax-stack-bound-")
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)

    def assert_valid_witness_chain(self, root_entry):
        chain = root_entry["witness_chain"]
        self.assertGreaterEqual(len(chain), 1)
        self.assertEqual(chain[0]["self_bytes"], root_entry["self_bytes"])
        running = 0
        for step in chain:
            self.assertIn(step["kind"], ("coax", "foreign"))
            self.assertIsInstance(step["proc"], str)
            self.assertTrue(step["proc"])
            self.assertIsInstance(step["c_symbol"], str)
            self.assertTrue(step["c_symbol"])
            self.assertIsInstance(step["file"], str)
            self.assertIsInstance(step["line"], int)
            self.assertGreaterEqual(step["self_bytes"], 0)
            running += step["self_bytes"]
            self.assertEqual(step["cumulative_bytes"], running)
        if root_entry["status"] == "bounded":
            self.assertEqual(running, root_entry["max_total_bytes"])

    def test_deterministic_schema_debug_and_release_and_proc_selection(self):
        unit = self.work / "control.coax"
        unit.write_text(
            "clock_read_ns :: () -> u64 #foreign #effects(foreign, clock) #stack_bound(256);\n"
            "sink_bytes :: (buf: [] const u8) -> u64 #foreign #effects(foreign, reads) #stack_bound(256);\n"
            "leaf_work :: (seed: u8) -> u64 #effects(foreign, reads, traps) {\n"
            "  local_buf: [2048] u8;\n"
            "  local_buf[0] = seed;\n"
            "  local_buf[2047] = seed;\n"
            "  return sink_bytes(local_buf[..]);\n"
            "}\n"
            "control_tick :: (seed: u8) -> u64 #export_c #effects(foreign, clock, reads, traps) #stack_bound(16384) {\n"
            "  t0 := clock_read_ns();\n"
            "  return t0 + leaf_work(seed);\n"
            "}\n"
        )

        # Repeated runs (with and without resident server) must be byte-for-byte identical.
        r1 = command([COMPILER, "deps", unit, "--library", "--stack"], env={"COAX_SERVE": "0"})
        r2 = command([COMPILER, "deps", unit, "--library", "--stack"], env={"COAX_SERVE": "0"})
        r3 = command([COMPILER, "deps", unit, "--library", "--stack"])
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertEqual(r1.stdout, r2.stdout)
        self.assertEqual(r1.stdout, r3.stdout)

        doc = json.loads(r1.stdout)
        self.assertEqual(doc["schema"], "coax.stack.v1")
        self.assertTrue(doc["compiler"]["version"].startswith("coax0 "))
        self.assertEqual(
            doc["compiler"]["sha256"],
            hashlib.sha256(COMPILER.read_bytes()).hexdigest(),
        )
        self.assertEqual(doc["cc"]["profile"], "debug")
        self.assertEqual(doc["cc"]["opt_flag"], "-O0")
        self.assertTrue(doc["cc"]["command"])
        self.assertTrue(doc["cc"]["version"])
        self.assertTrue(doc["target"])

        self.assertEqual(
            doc["summary"],
            {
                "root_count": 1,
                "bounded_count": 1,
                "recursive_count": 0,
                "dynamic_frame_count": 0,
                "foreign_unbounded_count": 0,
                "violated_bound_count": 0,
            },
        )
        root0 = doc["roots"][0]
        self.assertEqual(root0["proc"], "control_tick")
        self.assertEqual(root0["c_symbol"], "control_tick")
        self.assertEqual(root0["file"], str(unit.resolve()))
        self.assertEqual(root0["declared_stack_bound"], 16384)
        self.assertEqual(root0["status"], "bounded")
        self.assertTrue(root0["within_bound"])
        self.assertIsNone(root0["unbounded_reason"])
        self.assertGreaterEqual(root0["max_total_bytes"], 2048 + 128)
        self.assertLessEqual(root0["max_total_bytes"], 16384)
        self.assert_valid_witness_chain(root0)
        chain_procs = [w["proc"] for w in root0["witness_chain"]]
        self.assertEqual(chain_procs[:2], ["control_tick", "leaf_work"])
        self.assertEqual(root0["witness_chain"][-1]["proc"], "sink_bytes")
        self.assertEqual(root0["witness_chain"][-1]["kind"], "foreign")
        self.assertEqual(root0["witness_chain"][-1]["self_bytes"], 256)

        # --release (-O2) profile inspection and determinism
        rel1 = command([COMPILER, "deps", unit, "--library", "--stack", "--release"], env={"COAX_SERVE": "0"})
        rel2 = command([COMPILER, "deps", unit, "--library", "--stack", "--release"], env={"COAX_SERVE": "0"})
        self.assertEqual(rel1.returncode, 0, rel1.stderr)
        self.assertEqual(rel1.stdout, rel2.stdout)
        rel_doc = json.loads(rel1.stdout)
        self.assertEqual(rel_doc["cc"]["profile"], "release")
        self.assertEqual(rel_doc["cc"]["opt_flag"], "-O2")
        rel_root = rel_doc["roots"][0]
        self.assertEqual(rel_root["status"], "bounded")
        self.assertTrue(rel_root["within_bound"])
        self.assertGreaterEqual(rel_root["max_total_bytes"], 2048 + 128)
        self.assert_valid_witness_chain(rel_root)

        # --proc selects an internal non-exported procedure
        sub = command([COMPILER, "deps", unit, "--library", "--stack", "--proc", "leaf_work"])
        self.assertEqual(sub.returncode, 0, sub.stderr)
        sub_doc = json.loads(sub.stdout)
        self.assertEqual([r["proc"] for r in sub_doc["roots"]], ["leaf_work"])
        self.assertIsNone(sub_doc["roots"][0]["declared_stack_bound"])
        self.assertIsNone(sub_doc["roots"][0]["within_bound"])
        self.assertGreaterEqual(sub_doc["roots"][0]["self_bytes"], 2048)

    def test_generic_monomorphization_and_defer_frame_attribution(self):
        unit = self.work / "generic_defer.coax"
        unit.write_text(
            "touch :: (buf: [] const u8) -> u64 #foreign #effects(foreign, reads) #stack_bound(64);\n"
            "buf_work :: (marker: [$N] u8, seed: u8) -> u64 #effects(foreign, reads, traps) {\n"
            "  scratch: [$N] u8;\n"
            "  scratch[0] = marker[0] ^ seed;\n"
            "  scratch[scratch.count - 1] = seed;\n"
            "  return touch(scratch[..]);\n"
            "}\n"
            "no_defer_entry :: (seed: u8) -> u64 #export_c #effects(foreign, reads, traps) {\n"
            "  small_in: [512] u8;\n"
            "  small_in[0] = seed;\n"
            "  return buf_work(small_in, seed);\n"
            "}\n"
            "with_defer_entry :: (seed: u8) -> u64 #export_c #effects(foreign, reads, traps) {\n"
            "  small_in: [512] u8;\n"
            "  big_in: [4096] u8;\n"
            "  small_in[0] = seed;\n"
            "  big_in[0] = seed;\n"
            "  defer {\n"
            "    cleanup_buf: [3072] u8;\n"
            "    cleanup_buf[0] = seed;\n"
            "    cleanup_buf[3071] = seed;\n"
            "    _ = touch(cleanup_buf[..]);\n"
            "  }\n"
            "  a := buf_work(small_in, seed);\n"
            "  b := buf_work(big_in, seed);\n"
            "  return a ^ b;\n"
            "}\n"
        )

        # Inspect both monomorphized instances via --proc buf_work
        g_res = command([COMPILER, "deps", unit, "--library", "--stack", "--proc", "buf_work"])
        self.assertEqual(g_res.returncode, 0, g_res.stderr)
        g_doc = json.loads(g_res.stdout)
        self.assertEqual(len(g_doc["roots"]), 2)
        by_sym = {r["c_symbol"]: r for r in g_doc["roots"]}
        sym_512 = next(k for k in by_sym if "512" in k)
        sym_4096 = next(k for k in by_sym if "4096" in k)
        self.assertGreaterEqual(by_sym[sym_512]["self_bytes"], 512)
        self.assertLess(by_sym[sym_512]["self_bytes"], 2048)
        self.assertGreaterEqual(by_sym[sym_4096]["self_bytes"], 4096)
        self.assertGreater(by_sym[sym_4096]["self_bytes"] - by_sym[sym_512]["self_bytes"], 3000)

        # Inspect entry roots: with_defer_entry includes its [3072]u8 defer local in self_bytes
        # AND picks the larger 4096-byte buf_work instance along witness_chain!
        e_res = command([COMPILER, "deps", unit, "--library", "--stack"])
        self.assertEqual(e_res.returncode, 0, e_res.stderr)
        e_doc = json.loads(e_res.stdout)
        roots = {r["proc"]: r for r in e_doc["roots"]}
        self.assertGreaterEqual(roots["with_defer_entry"]["self_bytes"], 512 + 4096 + 3072)
        self.assertGreater(
            roots["with_defer_entry"]["self_bytes"] - roots["no_defer_entry"]["self_bytes"],
            6500,
        )
        w_syms = [w["c_symbol"] for w in roots["with_defer_entry"]["witness_chain"]]
        self.assertIn(sym_4096, w_syms)
        self.assertNotIn(sym_512, w_syms)
        self.assert_valid_witness_chain(roots["with_defer_entry"])

    def test_stack_bound_passes_on_build_lib_and_foreign_contract_wrapper(self):
        # 1. Library build (`coax lib`) with #foreign #requires/#ensures contract wrapper + #stack_bound
        lib_src = self.work / "bounded_lib.coax"
        lib_src.write_text(
            "hw_reg_op :: (v: u64) -> u64 #foreign #effects(foreign)\n"
            "  #requires(v > 0)\n"
            "  #ensures(result >= old(v))\n"
            "  #stack_bound(256);\n"
            "run_step :: (v: u64) -> u64 #export_c #effects(foreign, traps) #stack_bound(4096) {\n"
            "  frame: [512] u8;\n"
            "  frame[0] = cast,trunc(u8) v;\n"
            "  return hw_reg_op(v + cast(u64) frame[0]);\n"
            "}\n"
        )
        obj_out = self.work / "bounded_lib.o"
        r_lib = command([COMPILER, "lib", lib_src, "-o", obj_out])
        self.assertEqual(r_lib.returncode, 0, r_lib.stderr)
        self.assertTrue(obj_out.is_file())

        # Verify wrapper frame + 256 B foreign bound is reflected in coax.stack.v1
        r_stack = command([COMPILER, "deps", lib_src, "--library", "--stack"])
        self.assertEqual(r_stack.returncode, 0, r_stack.stderr)
        s_doc = json.loads(r_stack.stdout)
        root = s_doc["roots"][0]
        self.assertTrue(root["within_bound"])
        hw_step = next(w for w in root["witness_chain"] if w["proc"] == "hw_reg_op")
        self.assertEqual(hw_step["kind"], "foreign")
        # Wrapper allocates locals for old(v) + coax_ret, so wrapper + 256 > 256
        self.assertGreater(hw_step["self_bytes"], 256)

        # 2. Executable build (`coax build` & `coax build --release`)
        app_src = self.work / "bounded_app.coax"
        app_src.write_text(
            "compute_chunk :: (x: int) -> int #effects(traps) #stack_bound(2048) {\n"
            "  arr: [256] u8;\n"
            "  arr[0] = cast,trunc(u8) x;\n"
            "  return cast(int) arr[0];\n"
            "}\n"
            "main :: () #effects(io, traps) #stack_bound(8192) {\n"
            '  print("%\\n", compute_chunk(7));\n'
            "}\n"
        )
        exe_dbg = self.work / "bounded_app_dbg"
        exe_rel = self.work / "bounded_app_rel"
        r_dbg = command([COMPILER, "build", app_src, "-o", exe_dbg])
        self.assertEqual(r_dbg.returncode, 0, r_dbg.stderr)
        r_rel = command([COMPILER, "build", app_src, "--release", "-o", exe_rel])
        self.assertEqual(r_rel.returncode, 0, r_rel.stderr)
        self.assertEqual(subprocess.check_output([str(exe_dbg)], text=True).strip(), "7")
        self.assertEqual(subprocess.check_output([str(exe_rel)], text=True).strip(), "7")

    def test_e0949_leaf_overflow_and_generic_specialization_violation(self):
        # (a) Large [16384]u8 local array in leaf exceeding #stack_bound(16384)
        src = self.work / "overflow.coax"
        src.write_text(
            "scratch_work :: (x: u8) -> u8 #effects(traps) {\n"
            "  big: [16384] u8;\n"
            "  big[0] = x;\n"
            "  big[16383] = x;\n"
            "  return big[0] ^ big[16383];\n"
            "}\n"
            "decode_frame :: (x: u8) -> u8 #effects(traps) {\n"
            "  hdr: [4096] u8;\n"
            "  hdr[0] = scratch_work(x);\n"
            "  return hdr[0];\n"
            "}\n"
            "tick :: (x: u8) -> u8 #export_c #effects(traps) #stack_bound(16384) {\n"
            "  return decode_frame(x);\n"
            "}\n"
        )
        for cmd_args in [
            [COMPILER, "lib", src, "-o", self.work / "bad.o"],
            [COMPILER, "deps", src, "--library", "--stack"],
        ]:
            res = command(cmd_args)
            self.assertNotEqual(res.returncode, 0, cmd_args)
            self.assertEqual(res.stdout, "")
            self.assertIn("E0949", res.stderr)
            self.assertIn("tick (", res.stderr)
            self.assertIn("-> decode_frame (", res.stderr)
            self.assertIn("-> scratch_work (", res.stderr)
            self.assertIn("> 16384 B", res.stderr)
        self.assertFalse((self.work / "bad.o").exists())

        # Generic procedure with #stack_bound(2048): passes for [256]u8, fails E0949 when [8192]u8 is instantiated!
        gen_ok = self.work / "gen_ok.coax"
        gen_ok.write_text(
            "work :: (in_a: [$N] u8) -> u8 #effects(traps) #stack_bound(2048) {\n"
            "  tmp: [$N] u8;\n"
            "  tmp[0] = in_a[0];\n"
            "  return tmp[0];\n"
            "}\n"
            "entry :: () -> u8 #export_c #effects(traps) {\n"
            "  a: [256] u8;\n"
            "  return work(a);\n"
            "}\n"
        )
        r_gok = command([COMPILER, "deps", gen_ok, "--library", "--stack"])
        self.assertEqual(r_gok.returncode, 0, r_gok.stderr)

        gen_bad = self.work / "gen_bad.coax"
        gen_bad.write_text(
            "work :: (in_a: [$N] u8) -> u8 #effects(traps) #stack_bound(2048) {\n"
            "  tmp: [$N] u8;\n"
            "  tmp[0] = in_a[0];\n"
            "  return tmp[0];\n"
            "}\n"
            "entry :: () -> u8 #export_c #effects(traps) {\n"
            "  a: [256] u8;\n"
            "  b: [8192] u8;\n"
            "  return work(a) ^ work(b);\n"
            "}\n"
        )
        g_fail = command([COMPILER, "deps", gen_bad, "--library", "--stack"])
        self.assertNotEqual(g_fail.returncode, 0)
        self.assertIn("E0949", g_fail.stderr)
        self.assertIn("work (", g_fail.stderr)
        self.assertIn("> 2048 B", g_fail.stderr)

    def test_recursion_and_unbounded_foreign_status_and_e0949(self):
        # Unannotated recursion & unbounded #foreign: coax deps --stack exits 0 and classifies status cleanly.
        inspect_src = self.work / "unbounded_inspect.coax"
        inspect_src.write_text(
            "raw_c :: (x: int) -> int #foreign #effects(foreign);\n"
            "self_rec :: (n: int) -> int #export_c #effects(traps) {\n"
            "  if n <= 0 { return 0; }\n"
            "  return self_rec(n - 1);\n"
            "}\n"
            "pong :: (n: int) -> int #effects(traps) {\n"
            "  if n <= 0 { return 0; }\n"
            "  return ping(n - 1);\n"
            "}\n"
            "ping :: (n: int) -> int #export_c #effects(traps) {\n"
            "  if n <= 0 { return 1; }\n"
            "  return pong(n - 1);\n"
            "}\n"
            "call_foreign :: (x: int) -> int #export_c #effects(foreign) {\n"
            "  return raw_c(x);\n"
            "}\n"
        )
        r = command([COMPILER, "deps", inspect_src, "--library", "--stack"])
        self.assertEqual(r.returncode, 0, r.stderr)
        doc = json.loads(r.stdout)
        by_proc = {x["proc"]: x for x in doc["roots"]}

        self.assertEqual(by_proc["self_rec"]["status"], "recursive")
        self.assertIsNone(by_proc["self_rec"]["max_total_bytes"])
        self.assertEqual([w["proc"] for w in by_proc["self_rec"]["witness_chain"]], ["self_rec", "self_rec"])

        self.assertEqual(by_proc["ping"]["status"], "recursive")
        self.assertIsNone(by_proc["ping"]["max_total_bytes"])
        self.assertEqual([w["proc"] for w in by_proc["ping"]["witness_chain"]], ["ping", "pong", "ping"])

        self.assertEqual(by_proc["call_foreign"]["status"], "foreign_unbounded")
        self.assertIsNone(by_proc["call_foreign"]["max_total_bytes"])
        self.assertEqual([w["proc"] for w in by_proc["call_foreign"]["witness_chain"]], ["call_foreign", "raw_c"])
        self.assertEqual(doc["summary"]["recursive_count"], 2)
        self.assertEqual(doc["summary"]["foreign_unbounded_count"], 1)

        # Annotated with #stack_bound: direct recursion, mutual recursion, and unbounded #foreign all fail E0949!
        direct_bad = self.work / "direct_rec_bad.coax"
        direct_bad.write_text(
            "self_rec :: (n: int) -> int #export_c #effects(traps) #stack_bound(4096) {\n"
            "  if n <= 0 { return 0; }\n"
            "  return self_rec(n - 1);\n"
            "}\n"
        )
        r_dir = command([COMPILER, "lib", direct_bad, "-o", self.work / "d.o"])
        self.assertNotEqual(r_dir.returncode, 0)
        self.assertIn("E0949", r_dir.stderr)
        self.assertIn("self_rec (", r_dir.stderr)

        mutual_bad = self.work / "mutual_rec_bad.coax"
        mutual_bad.write_text(
            "b :: (n: int) -> int #effects(traps) { if n <= 0 { return 0; } return a(n - 1); }\n"
            "a :: (n: int) -> int #export_c #effects(traps) #stack_bound(4096) {\n"
            "  if n <= 0 { return 1; }\n"
            "  return b(n - 1);\n"
            "}\n"
        )
        r_mut = command([COMPILER, "lib", mutual_bad, "-o", self.work / "m.o"])
        self.assertNotEqual(r_mut.returncode, 0)
        self.assertIn("E0949", r_mut.stderr)
        self.assertIn("a (", r_mut.stderr)
        self.assertIn("-> b (", r_mut.stderr)

        foreign_bad = self.work / "foreign_bad.coax"
        foreign_bad.write_text(
            "raw_c :: (x: int) -> int #foreign #effects(foreign);\n"
            "mid :: (x: int) -> int #effects(foreign) { return raw_c(x); }\n"
            "top :: (x: int) -> int #export_c #effects(foreign) #stack_bound(4096) {\n"
            "  return mid(x);\n"
            "}\n"
        )
        r_for = command([COMPILER, "lib", foreign_bad, "-o", self.work / "f.o"])
        self.assertNotEqual(r_for.returncode, 0)
        self.assertIn("E0949", r_for.stderr)
        self.assertIn("raw_c", r_for.stderr)
        self.assertIn("top (", r_for.stderr)
        self.assertIn("-> mid (", r_for.stderr)

    def test_invalid_duplicate_and_device_stack_bound_refusals(self):
        cases = [
            "f :: () #pure #stack_bound(256) #stack_bound(512) {}\n",
            "f :: () #pure #stack_bound(-1) {}\n",
            "f :: () #pure #stack_bound(1.5) {}\n",
            "f :: () #pure #stack_bound() {}\n",
            "f :: () #pure #stack_bound {}\n",
            "f :: () #pure #stack_bound(9223372036854775808) {}\n",
        ]
        for idx, code in enumerate(cases):
            p = self.work / f"bad_syntax_{idx}.coax"
            p.write_text(code)
            r = command([COMPILER, "check", p, "--library"])
            self.assertNotEqual(r.returncode, 0, code)
            self.assertIn("E0949", r.stderr, code)

        dev = self.work / "dev_kernel.coax"
        dev.write_text(
            "kern :: (out: [] f32) #export_c #effects(writes, traps) #stack_bound(512) {\n"
            "  if out.count > 0 { out[0] = 1.0f32; }\n"
            "}\n"
        )
        for subcmd in ("cuda", "metal-compute"):
            r_dev = command([COMPILER, subcmd, dev])
            self.assertNotEqual(r_dev.returncode, 0, subcmd)
            self.assertIn("E0949", r_dev.stderr, subcmd)

    def test_gcc_three_colon_clone_suffix_and_dynamic_frame_su_parsing(self):
        # Wrapper around host cc that rewrites emitted .su records into GCC 3-colon
        # format (<file>:<line>:<col>:<sym>.constprop.0 / dynamic,bounded) to verify
        # cross-compiler .su parsing and dynamic_frame detection on every host.
        real_cc = os.environ.get("COAX_CC", "cc")
        wrapper = self.work / "mock_gcc_su.py"
        wrapper.write_text(
            "#!/usr/bin/env python3\n"
            "import os, subprocess, sys\n"
            f"rc = subprocess.call([{real_cc!r}, *sys.argv[1:]])\n"
            "if rc == 0 and '-fstack-usage' in sys.argv and '-o' in sys.argv:\n"
            "    o_idx = sys.argv.index('-o') + 1\n"
            "    su = os.path.splitext(sys.argv[o_idx])[0] + '.su'\n"
            "    if os.path.exists(su):\n"
            "        mode = os.environ.get('MOCK_SU_MODE', 'gcc_static')\n"
            "        out = []\n"
            "        with open(su, 'r', encoding='utf-8') as f:\n"
            "            for line in f:\n"
            "                p = line.rstrip('\\r\\n').split('\\t')\n"
            "                if len(p) >= 3:\n"
            "                    sym = p[0].rsplit(':', 1)[-1]\n"
            "                    if mode == 'gcc_static' and 'helper' in sym:\n"
            "                        out.append(f'/tmp/weird:colon/u.c:42:7:{sym}.constprop.0\\t640\\tstatic\\n')\n"
            "                        out.append(f'/tmp/weird:colon/u.c:42:7:{sym}.part.0\\t128\\tstatic\\n')\n"
            "                    elif mode == 'dynamic' and 'helper' in sym:\n"
            "                        out.append(f'/tmp/u.c:10:3:{sym}\\t48\\tdynamic,bounded\\n')\n"
            "                    else:\n"
            "                        out.append(f'/tmp/u.c:1:1:{sym}\\t{p[1]}\\t{p[2]}\\n')\n"
            "        with open(su, 'w', encoding='utf-8') as f:\n"
            "            f.writelines(out)\n"
            "sys.exit(rc)\n"
        )
        wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR)

        src = self.work / "su_modes.coax"
        src.write_text(
            "helper :: (x: int) -> int #pure { return x; }\n"
            "entry :: (x: int) -> int #export_c #pure { return helper(x); }\n"
        )
        env_gcc = {"COAX_CC": str(wrapper), "MOCK_SU_MODE": "gcc_static", "COAX_SERVE": "0"}
        r_gcc = command([COMPILER, "deps", src, "--library", "--stack"], env=env_gcc)
        self.assertEqual(r_gcc.returncode, 0, r_gcc.stderr)
        doc_gcc = json.loads(r_gcc.stdout)
        root_gcc = doc_gcc["roots"][0]
        self.assertEqual(root_gcc["status"], "bounded")
        helper_step = next(w for w in root_gcc["witness_chain"] if w["proc"] == "helper")
        self.assertEqual(helper_step["self_bytes"], 640 + 128)

        # Dynamic frame reported on unannotated root, and refused with E0949 when #stack_bound is present.
        env_dyn = {"COAX_CC": str(wrapper), "MOCK_SU_MODE": "dynamic", "COAX_SERVE": "0"}
        r_dyn = command([COMPILER, "deps", src, "--library", "--stack"], env=env_dyn)
        self.assertEqual(r_dyn.returncode, 0, r_dyn.stderr)
        doc_dyn = json.loads(r_dyn.stdout)
        self.assertEqual(doc_dyn["roots"][0]["status"], "dynamic_frame")
        self.assertEqual(doc_dyn["summary"]["dynamic_frame_count"], 1)
        self.assertIn("dynamic,bounded", doc_dyn["roots"][0]["unbounded_reason"])

        src_bounded = self.work / "su_dyn_bounded.coax"
        src_bounded.write_text(
            "helper :: (x: int) -> int #pure { return x; }\n"
            "entry :: (x: int) -> int #export_c #pure #stack_bound(4096) { return helper(x); }\n"
        )
        r_dyn_fail = command([COMPILER, "lib", src_bounded, "-o", self.work / "dyn.o"], env=env_dyn)
        self.assertNotEqual(r_dyn_fail.returncode, 0)
        self.assertIn("E0949", r_dyn_fail.stderr)
        self.assertIn("dynamic stack frame", r_dyn_fail.stderr)

    def test_trust_manifest_surfaces_foreign_stack_bound_bytes_and_cli_exclusivity(self):
        unit = self.work / "trust_stack.coax"
        unit.write_text(
            "bounded_c :: (x: u64) -> u64 #foreign #effects(foreign, clock) #stack_bound(256);\n"
            "unbounded_c :: (x: u64) -> u64 #foreign #effects(foreign);\n"
            "entry :: (x: u64) -> u64 #export_c #effects(foreign, clock) {\n"
            "  return bounded_c(x) ^ unbounded_c(x);\n"
            "}\n"
        )
        r = command([COMPILER, "deps", unit, "--library", "--trust"])
        self.assertEqual(r.returncode, 0, r.stderr)
        doc = json.loads(r.stdout)
        by_name = {f["name"]: f for f in doc["foreign_assumptions"]}
        self.assertEqual(by_name["bounded_c"]["stack_bound_bytes"], 256)
        self.assertIsNone(by_name["unbounded_c"]["stack_bound_bytes"])

        for bad_flags in [
            ("--stack", "--proc", "does_not_exist"),
            ("--stack", "--proc"),
            ("--stack", "--proc", ""),
            ("--stack", "--trust"),
            ("--trust", "--stack"),
            ("--stack", "--effects"),
            ("--effects", "--stack"),
            ("--stack", "--lowering"),
            ("--stack", "--declarations"),
            ("--stack", "--modules"),
            ("--stack", "--stack"),
        ]:
            bad = command([COMPILER, "deps", unit, "--library", *bad_flags])
            self.assertNotEqual(bad.returncode, 0, bad_flags)
            self.assertEqual(bad.stdout, "", bad_flags)
            self.assertNotEqual(bad.stderr, "", bad_flags)

    def test_cutoff_cache_invalidation_and_transaction_helpers(self):
        cache_dir = self.work / "check-cache"
        cache_dir.mkdir()
        env = {"COAX_CHECK_CACHE": str(cache_dir)}

        lib = self.work / "dep_lib.coax"
        lib.write_text(
            "dep_step :: (x: u8) -> u8 #effects(traps) {\n"
            "  small: [128] u8;\n"
            "  small[0] = x;\n"
            "  return small[0];\n"
            "}\n"
        )
        entry = self.work / "dep_entry.coax"
        entry.write_text(
            '#load "dep_lib.coax";\n'
            "entry_step :: (buf: [] u8) -> u8 #export_c #effects(reads, writes, traps) #stack_bound(4096) {\n"
            "  #transaction {\n"
            "    if buf.count > 0 { buf[0] = dep_step(buf[0]); }\n"
            "  }\n"
            "  return ifx buf.count > 0 then buf[0] else 0;\n"
            "}\n"
        )

        # First build passes and populates cutoff cache
        out_o = self.work / "dep_entry.o"
        r1 = command([COMPILER, "lib", entry, "-o", out_o], env=env)
        self.assertEqual(r1.returncode, 0, r1.stderr)

        # Mutate only dep_lib.coax's body (same signature!) to allocate [8192]u8 -> must fail E0949!
        lib.write_text(
            "dep_step :: (x: u8) -> u8 #effects(traps) {\n"
            "  huge: [8192] u8;\n"
            "  huge[0] = x;\n"
            "  huge[8191] = x;\n"
            "  return huge[0] ^ huge[8191];\n"
            "}\n"
        )
        r2 = command([COMPILER, "lib", entry, "-o", out_o], env=env)
        self.assertNotEqual(r2.returncode, 0)
        self.assertIn("E0949", r2.stderr)
        self.assertIn("dep_step", r2.stderr)


if __name__ == "__main__":
    unittest.main()
