#!/usr/bin/env python3
# Firm reason: 2 (independent compiler diagnostic, coax.goals.v1 JSON schema, and counterexample shrinking oracle; no product implementation)
"""Verify typed synthesis holes (?_ + coax check --goals [--json] / E0952) and deterministic counterexample shrinking (#30)."""
import json
import os
import re
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COMPILER = Path(os.environ.get("COAX_TEST_COMPILER", ROOT / "coax/bin/coax")).resolve()
QUANTITY = ROOT / "coax/lib/quantity.coax"
REF_TWIN = ROOT / "coax/lib/compute/ref_twin.coax"


class GoalsAndShrinkTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="coax-goals-shrink-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)

    def run_coax(self, args, source: str, env_extra=None, fname="case.coax"):
        p = self.work / fname
        p.write_text(source)
        env = dict(os.environ)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [str(COMPILER), *args, str(p)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )

    def test_multi_hole_goals_json_human_and_serve(self):
        src = f'''#load "{QUANTITY}" as u;
World :: struct @frame(handedness=right, convention=cartesian, continuity=continuous, min_precision=f64) {{}}
Ticket :: struct @linear {{ id: u32; }}
consume_ticket :: (consume t: Ticket) #effects(computes) {{ _ := t.id; }}
scale :: (xs: [] $T, factor: $T) -> [] $T #effects(computes, reads) {{ _ := factor; return xs; }}
Err :: enum u8 {{ bad = 0; }}
Res :: union {{ ok: u32; err: Err; }}

step_frame :: (pos: u.Quantity(u.Metre, f64), dt: u.Quantity(u.Second, f64), vel: ?_) -> u.Quantity(u.Metre, f64) #effects(computes) {{
  return pos + dt * ?_;
}}

spatial_and_linear :: (
  p: Point3(World, u.Metre, f64),
  buf: [] f32,
  i: s64,
  consume t_used: Ticket,
  consume t_live: Ticket
) -> Res #effects(computes, reads) {{
  consume_ticket(t_used);
  moved_p: Point3(World, u.Metre, f64) = p + ?_;
  _ := moved_p;
  scaled := scale(?_, 3.5f32);
  _ := scaled;
  if i >= 0 && i < buf.count {{
    elem: f32 = ?_;
    _ := elem;
  }}
  return ?_;
}}
main :: () {{}}
'''
        # 1. JSON mode (direct COAX_SERVE=0 and via resident COAX_SERVE=1)
        for serve in ("0", "1"):
            r = self.run_coax(["check", "--goals", "--json"], src, env_extra={"COAX_SERVE": serve})
            self.assertEqual(r.returncode, 0, r.stderr)
            doc = json.loads(r.stdout)
            self.assertEqual(doc["schema"], "coax.goals.v1")
            self.assertEqual(doc["hole_count"], 6)
            holes = doc["holes"]

            # h0: type hole vel: ?_
            self.assertEqual(holes[0]["hole_id"], "h0")
            self.assertEqual(holes[0]["kind"], "type")
            self.assertEqual(holes[0]["enclosing_proc"], "step_frame")

            # h1: dt * ?_ -> derived velocity unit (Metre * Second^-1)
            self.assertEqual(holes[1]["enclosing_proc"], "step_frame")
            self.assertIn("Quantity", holes[1]["expected_type"])
            self.assertEqual(holes[1]["effects_allowed"], ["computes"])
            dims = holes[1]["type_info"].get("dimensions", {})
            self.assertEqual(dims.get("length"), 1)
            self.assertEqual(dims.get("time"), -1)

            # h2: p + ?_ -> Vector3(World, Metre, f64) with @linear moved vs live
            self.assertEqual(holes[2]["enclosing_proc"], "spatial_and_linear")
            self.assertIn("Vector3", holes[2]["expected_type"])
            self.assertEqual(holes[2]["type_info"].get("frame"), "World")
            scope_by_name = {v["name"]: v for v in holes[2]["in_scope"]}
            self.assertEqual(scope_by_name["t_used"]["linear_state"], "moved")
            self.assertEqual(scope_by_name["t_live"]["linear_state"], "live")
            self.assertIn("t_live", holes[2]["unconsumed_linear"])
            self.assertNotIn("t_used", holes[2]["unconsumed_linear"])

            # h3: scale(?_, 3.5f32) -> concrete []f32
            self.assertIn("f32", holes[3]["expected_type"])
            self.assertTrue(holes[3]["expected_type"].startswith("[]"))

            # h4: inside `if i >= 0 && i < buf.count` -> dominating branch facts
            self.assertEqual(holes[4]["expected_type"], "f32")
            facts_joined = " ; ".join(holes[4]["facts"])
            self.assertIn("i", facts_joined)
            self.assertIn("buf.count", facts_joined)

            # h5: return ?_ -> union Res, effects_allowed = [computes, reads]
            self.assertEqual(holes[5]["expected_type"], "Res")
            self.assertEqual(holes[5]["effects_allowed"], ["computes", "reads"])

        # 2. Human summary mode
        rh = self.run_coax(["check", "--goals"], src, env_extra={"COAX_SERVE": "0"})
        self.assertEqual(rh.returncode, 0, rh.stderr)
        self.assertIn("goal[h0]", rh.stdout)
        self.assertIn("unconsumed_linear: t_live", rh.stdout)
        self.assertIn("effects_allowed: computes, reads", rh.stdout)

    def test_e0952_refuses_non_goals_commands(self):
        src = "f :: (x: s64) -> s64 { return x + ?_; }\nmain :: () {}\n"
        for cmd in (["check"], ["c"], ["build", "-o", str(self.work / "out.bin")], ["test"], ["prove"]):
            r = self.run_coax(cmd, src, env_extra={"COAX_SERVE": "0"})
            self.assertNotEqual(r.returncode, 0, f"expected E0952 on {cmd}")
            self.assertIn("E0952", r.stderr)
            self.assertIn("--goals", r.stderr)

    def test_forall_shrinking_minimal_witness_latency_and_reproducer(self):
        base_prog = """
check_prop :: (a: s64, b: s64, xs: [16] u8) -> bool #effects(computes, reads, traps) {
  return !(a + b > 100 && xs[3] == 0xff);
}
main :: () {}
"""
        forall_src = base_prog + """
#forall "sum_and_byte" (a: s64, b: s64, xs: [16] u8) #seed 42 #cases 512 {
  #assert check_prop(a, b, xs);
}
"""
        # Warm resident/stdlib if any, then run test
        r = self.run_coax(["test"], forall_src, env_extra={"COAX_SERVE": "0"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("E0406", r.stderr)
        self.assertIn("initial counterexample: seed = 42", r.stderr)

        # Verify < 10 ms reported check + shrink runtime
        m_ms = re.search(r'FAIL #forall "?sum_and_byte"? \((\d+) ms\)', r.stdout)
        self.assertIsNotNone(m_ms, f"missing FAIL timing line in stdout: {r.stdout}")
        self.assertLess(int(m_ms.group(1)), 10, f"expected < 10 ms shrink, got {m_ms.group(1)} ms")

        # Verify minimal witness: (a=0, b=101) or (a=101, b=0), xs[3]=255 and all other xs[k]=0
        expected_xs = "[0, 0, 0, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]"
        valid_min = (
            f"counterexample: a = 0, b = 101, xs = {expected_xs}" in r.stderr
            or f"counterexample: a = 101, b = 0, xs = {expected_xs}" in r.stderr
        )
        self.assertTrue(valid_min, f"unexpected counterexample in:\n{r.stderr}")

        # Extract emitted #test reproducer block and verify it reproduces E0406 verbatim
        m_repro = re.search(r"reproduce with:\n(#test [^\n]+\{\n(?:  .*\n)*\})", r.stderr)
        self.assertIsNotNone(m_repro, f"missing #test reproducer in:\n{r.stderr}")
        repro_block = m_repro.group(1)
        r_repro = self.run_coax(["test"], base_prog + "\n" + repro_block + "\n", env_extra={"COAX_SERVE": "0"}, fname="repro.coax")
        self.assertNotEqual(r_repro.returncode, 0)
        self.assertIn("E0406", r_repro.stderr)

        # Verify --no-shrink skips shrinking and reports raw first-hit witness
        r_raw = self.run_coax(["test", "--no-shrink"], forall_src, env_extra={"COAX_SERVE": "0"})
        self.assertNotEqual(r_raw.returncode, 0)
        self.assertNotIn(f"counterexample: a = 0, b = 101, xs = {expected_xs}", r_raw.stderr)

        # Verify --shrink-steps 0 also skips shrinking
        r_zero = self.run_coax(["test", "--shrink-steps", "0"], forall_src, env_extra={"COAX_SERVE": "0"})
        self.assertNotEqual(r_zero.returncode, 0)
        self.assertNotIn(f"counterexample: a = 0, b = 101, xs = {expected_xs}", r_zero.stderr)

    def test_float_slice_struct_and_ref_of_shrinking(self):
        # 1. Float + slice + struct coordinate-wise shrinking
        src_types = """
Pair :: struct { x: f64; tag: s32; }
#forall "compound_shrink" (p: Pair, ys: [] u8) #seed 7 #cases 512 {
  #assert !(p.x > 3.0 && p.tag < -10 && ys.count >= 2 && ys[1] >= 100);
}
main :: () {}
"""
        r = self.run_coax(["test"], src_types, env_extra={"COAX_SERVE": "0"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("tag = -11", r.stderr)
        self.assertIn("ys = [0, 100]", r.stderr)

        # 2. #ref_of differential failure shrinking (M = 17 -> minimal failing shape)
        src_ref = f'''#load "{REF_TWIN}";
ref_scale :: (out: [] f32, m: s64) #effects(computes, reads, writes, traps) {{
  for i: 0..<m {{ if i < out.count {{ out[i] = 2.0f32; }} }}
}}
fast_scale :: (out: [] f32, m: s64) #ref_of(ref_scale) #effects(computes, reads, writes, traps) {{
  for i: 0..<m {{
    if i < out.count {{
      out[i] = ifx i >= 4 then 99.0f32 else 2.0f32;
    }}
  }}
}}
#test "ref_of_shrink" {{
  buf: [32] f32;
  fast_scale(buf[..], 17);
}}
main :: () {{}}
'''
        r_ref = self.run_coax(["test"], src_ref, env_extra={"COAX_SERVE": "0"})
        self.assertNotEqual(r_ref.returncode, 0)
        self.assertIn("E0406", r_ref.stderr)
        self.assertIn("m = 5", r_ref.stderr)
        self.assertIn("reproduce with:", r_ref.stderr)


if __name__ == "__main__":
    unittest.main()
