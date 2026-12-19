#!/usr/bin/env python3
# Firm reason: 2 (independent compiler diagnostic, @linear ownership, R3 region escape, and native zero-overhead oracle; no product implementation)
"""Verify @linear move-only resource tickets (E0925-E0927), R3 view-holding aggregate region bounds (E0928/E0383), and coax/lib/mem/{slab,arena}.coax (#27)."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
COMPILER = Path(os.environ.get("COAX_TEST_COMPILER", os.environ.get("COAX_BIN", ROOT / "bin/coax")))

KV_PRELUDE = """
PoolErr :: enum u8 {
  Full;
  BadSlot;
}

KvPool :: struct {
  live_mask: u32;
  allocs: int;
  frees: int;
}

KvPageTicket :: struct @linear {
  slot: u32;
  epoch: u32;
}

alloc_page :: (pool: [] KvPool) -> Result(KvPageTicket, PoolErr) #effects(reads, writes, traps) {
  for i: 0..<4 {
    bit := cast(u32) (1 << i);
    if (pool[0].live_mask & bit) == 0 {
      pool[0].live_mask |= bit;
      pool[0].allocs += 1;
      return Result(KvPageTicket, PoolErr).{ ok = KvPageTicket.{ slot = cast(u32) i, epoch = 1 } };
    }
  }
  return Result(KvPageTicket, PoolErr).{ err = PoolErr.Full };
}

peek_slot :: (ref ticket: KvPageTicket) -> u32 #pure {
  return ticket.slot;
}

free_page :: (pool: [] KvPool, consume ticket: KvPageTicket)
  #effects(reads, writes, traps)
  #ensures(old(ticket.slot) < 32 || pool[0].frees == old(pool[0].frees))
{
  if ticket.slot < 4 {
    bit := cast(u32) (1 << cast(int) ticket.slot);
    pool[0].live_mask &= (bit ^ 0xFFFFFFFF);
    pool[0].frees += 1;
  }
}
"""


def run(*args, ok=True, timeout=90):
    env = os.environ.copy()
    env["COAX_SERVE"] = "0"
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=timeout, env=env)
    if ok and r.returncode != 0:
        raise AssertionError(f"command failed ({r.returncode}): {args}\nstdout:\n{r.stdout}\nstderr:\n{r.stderr}")
    return r


class LinearAndRegionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="coax-linear-")
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def write(self, name: str, text: str) -> Path:
        p = self.dir / name
        p.write_text(text)
        return p

    def assert_refused(self, name: str, body: str, expected_code: str, substr: str = ""):
        p = self.write(name, KV_PRELUDE + body)
        r = run(COMPILER, "check", p, "--library", ok=False)
        self.assertNotEqual(r.returncode, 0, f"{name} unexpectedly succeeded")
        self.assertIn(f"error[{expected_code}]", r.stderr, f"{name}: expected {expected_code}, got:\n{r.stderr}")
        if substr:
            self.assertIn(substr, r.stderr, f"{name}: expected {substr!r} in:\n{r.stderr}")

    def test_explain_error_codes(self):
        for code in ("E0925", "E0926", "E0927", "E0928"):
            r = run(COMPILER, "explain", code)
            self.assertIn(code, r.stdout)

    def test_positive_linear_switch_defer_try_and_release_codegen(self):
        src = self.write(
            "linear_ok.coax",
            KV_PRELUDE
            + """
#import "Basic";

fallible_two_pages_with_defer :: (pool: [] KvPool) -> Result(u32, PoolErr) #effects(reads, writes, traps) {
  p0 := try alloc_page(pool);
  defer free_page(pool, p0);
  p1 := try alloc_page(pool);
  defer free_page(pool, p1);
  return Result(u32, PoolErr).{ ok = peek_slot(p0) + p1.slot + 10 };
}

loop_defer_early_exits :: (pool: [] KvPool) -> u32 #effects(reads, writes, traps) {
  acc: u32 = 0;
  for step: 0..<5 {
    switch alloc_page(pool) {
      case err(e) { return 999; }
      case ok(tok) {
        defer free_page(pool, tok);
        if step == 1 { continue; }
        if step == 3 { break; }
        acc += peek_slot(tok) + tok.epoch;
      }
    }
  }
  return acc;
}

verify_all :: () -> int #export_c #effects(reads, writes, traps) {
  pool: [1] KvPool;

  // Fill 3 slots first so the 2nd alloc inside fallible_two_pages_with_defer triggers `try` early-return,
  // proving `defer free_page(pool, p0)` runs on `try` unwind without leaking p0!
  a := alloc_page(pool[..]);
  b := alloc_page(pool[..]);
  c := alloc_page(pool[..]);
  switch fallible_two_pages_with_defer(pool[..]) {
    case ok(v) { #assert false; }
    case err(e) { #assert e == PoolErr.Full; }
  }
  // p0 was allocated (4th slot) and immediately freed by defer when p1 failed!
  #assert pool[0].allocs == 4 && pool[0].frees == 1 && pool[0].live_mask == 7;

  switch a { case ok(t) { free_page(pool[..], t); } case err(e) { #assert false; } }
  switch b { case ok(t) { free_page(pool[..], t); } case err(e) { #assert false; } }
  switch c { case ok(t) { free_page(pool[..], t); } case err(e) { #assert false; } }
  #assert pool[0].live_mask == 0 && pool[0].frees == 4;

  switch fallible_two_pages_with_defer(pool[..]) {
    case err(e) { #assert false; }
    case ok(sum) { #assert sum == 11; }
  }
  #assert pool[0].live_mask == 0 && pool[0].allocs == 6 && pool[0].frees == 6;

  got := loop_defer_early_exits(pool[..]);
  // step 0 (+1), step 1 (continue), step 2 (+1), step 3 (break): 4 allocs, 4 frees, sum == 2
  #assert got == 2 && pool[0].live_mask == 0 && pool[0].allocs == 10 && pool[0].frees == 10;
  return 1;
}

main :: () {
  print("LINEAR_OK=%\\n", verify_all());
}

#test "linear tickets verify in evaluator" {
  #assert verify_all() == 1;
}
""",
        )
        run(COMPILER, "test", src)
        exe = self.dir / "linear_ok_bin"
        run(COMPILER, "build", src, "--release", "-o", exe)
        out = run(exe).stdout.strip()
        self.assertEqual(out, "LINEAR_OK=1")

    def test_negative_E0925_double_move_use_after_move_and_ref_move(self):
        # 1. Double release
        self.assert_refused(
            "double_free.coax",
            """
f :: (pool: [] KvPool) #effects(reads, writes, traps) {
  switch alloc_page(pool) {
    case err(e) {}
    case ok(t) {
      free_page(pool, t);
      free_page(pool, t);
    }
  }
}
""",
            "E0925",
            "moved @linear value 't'",
        )
        # 2. Scalar field read after move
        self.assert_refused(
            "read_after_move.coax",
            """
f :: (pool: [] KvPool) -> u32 #effects(reads, writes, traps) {
  switch alloc_page(pool) {
    case err(e) { return 0; }
    case ok(t) {
      free_page(pool, t);
      return t.slot;
    }
  }
}
""",
            "E0925",
        )
        # 3. Moving a borrowed `ref` parameter
        self.assert_refused(
            "move_ref.coax",
            """
bad :: (pool: [] KvPool, ref t: KvPageTicket) #effects(reads, writes, traps) {
  free_page(pool, t);
}
""",
            "E0925",
            "borrowed 'ref'",
        )
        # 4. Moving a local already scheduled for consumption by `defer`
        self.assert_refused(
            "move_after_defer.coax",
            """
bad :: (pool: [] KvPool) #effects(reads, writes, traps) {
  switch alloc_page(pool) {
    case err(e) {}
    case ok(t) {
      defer free_page(pool, t);
      free_page(pool, t);
    }
  }
}
""",
            "E0925",
            "defer",
        )
        # 5. Instantiating $T: copyable with a @linear type refuses with E0806
        self.assert_refused(
            "copyable_linear.coax",
            """
dup :: (x: $T: copyable) -> $T #pure { return x; }
bad :: (consume t: KvPageTicket) -> KvPageTicket #pure {
  return dup(t);
}
""",
            "E0806",
            "copyable",
        )

    def test_negative_E0926_unconsumed_exits_branches_and_try_leaks(self):
        # 1. Scope exit leak
        self.assert_refused(
            "leak_scope.coax",
            """
f :: (pool: [] KvPool) #effects(reads, writes, traps) {
  switch alloc_page(pool) {
    case err(e) {}
    case ok(t) {
      _ = t.slot;
    }
  }
}
""",
            "E0926",
            "'t'",
        )
        # 2. `try` early-return leak without `defer`
        self.assert_refused(
            "leak_try.coax",
            """
f :: (pool: [] KvPool) -> Result(u32, PoolErr) #effects(reads, writes, traps) {
  t0 := try alloc_page(pool);
  t1 := try alloc_page(pool);
  free_page(pool, t0);
  free_page(pool, t1);
  return Result(u32, PoolErr).{ ok = 1 };
}
""",
            "E0926",
            "'try' early-return",
        )
        # 3. Branch-asymmetric consumption in `if`
        self.assert_refused(
            "leak_branch.coax",
            """
f :: (pool: [] KvPool, flag: bool) #effects(reads, writes, traps) {
  switch alloc_page(pool) {
    case err(e) {}
    case ok(t) {
      if flag {
        free_page(pool, t);
      }
    }
  }
}
""",
            "E0926",
            "branches of 'if' disagree",
        )
        # 4. Switch arm discarding linear payload with '_' (`case ok(_) {}`)
        self.assert_refused(
            "drop_switch_payload.coax",
            """
f :: (pool: [] KvPool) #effects(reads, writes, traps) {
  switch alloc_page(pool) {
    case err(e) {}
    case ok(_) {}
  }
}
""",
            "E0926",
            "cannot discard @linear payload",
        )
        # 5. Explicit `_ = ...` discard of linear ticket
        self.assert_refused(
            "discard_linear.coax",
            """
f :: (pool: [] KvPool) -> Result(void, PoolErr) #effects(reads, writes, traps) {
  _ = try alloc_page(pool);
  return Result(void, PoolErr).{ ok };
}
""",
            "E0926",
        )

    def test_negative_E0927_invalid_placements_and_old_snapshot(self):
        # 1. Slice view over @linear elements
        self.assert_refused(
            "slice_linear.coax",
            """
f :: (xs: [] KvPageTicket) #pure {}
""",
            "E0927",
        )
        # 2. Default-initialized @linear array fill
        self.assert_refused(
            "default_array_linear.coax",
            """
f :: () #pure {
  arr: [4] KvPageTicket;
}
""",
            "E0927",
        )
        # 3. Global @linear constant
        self.assert_refused(
            "global_linear.coax",
            """
GLOBAL_TICKET :: KvPageTicket.{ slot = 0, epoch = 1 };
""",
            "E0927",
        )
        # 4. Whole-ticket `old(ticket)` snapshot (vs allowed `old(ticket.slot)`)
        self.assert_refused(
            "old_whole_ticket.coax",
            """
bad :: (pool: [] KvPool, consume t: KvPageTicket)
  #effects(reads, writes, traps)
  #ensures(old(t).slot == 0)
{
  free_page(pool, t);
}
""",
            "E0927",
            "old(expr)",
        )
        # 5. Capturing/moving outer @linear binding inside #transaction
        self.assert_refused(
            "tx_capture_linear.coax",
            """
bad :: (pool: [] KvPool, flag: bool) -> Result(void, PoolErr) #effects(reads, writes, traps) {
  t := try alloc_page(pool);
  #transaction {
    free_page(pool, t);
  }
  return Result(void, PoolErr).{ ok };
}
""",
            "E0927",
            "#transaction",
        )

    def test_R3_view_holding_struct_region_escapes_across_helpers_and_arena(self):
        # 1. Returning view-holding struct through transitive helpers reports E0383 with field & line provenance
        p_ret = self.write(
            "r3_return_helper.coax",
            """
Span :: struct { bytes: [] const u8; }
Outer :: struct { span: Span; }

make_span :: (xs: [] const u8) -> Span #pure { return Span.{ bytes = xs }; }
wrap_outer :: (s: Span) -> Outer #pure { return Outer.{ span = s }; }

bad_return :: () -> Outer #pure {
  buf: [8] u8;
  return wrap_outer(make_span(buf[..]));
}
""",
        )
        r = run(COMPILER, "check", p_ret, "--library", ok=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("error[E0383]", r.stderr)
        self.assertIn("borrows local 'buf' declared at line 9", r.stderr)

        # 2. Inner stack block escape of view-holding struct through helper reports E0928 with provenance
        p_blk = self.write(
            "r3_inner_block.coax",
            """
Span :: struct { bytes: [] const u8; }
make_span :: (xs: [] const u8) -> Span #pure { return Span.{ bytes = xs }; }

bad_block :: (cond: bool) -> u8 #effects(traps) {
  outer: Span;
  if cond {
    buf: [8] u8;
    outer = make_span(buf[..]);
  }
  return outer.bytes[0];
}
""",
        )
        r2 = run(COMPILER, "check", p_blk, "--library", ok=False)
        self.assertNotEqual(r2.returncode, 0)
        self.assertIn("error[E0928]", r2.stderr)
        self.assertIn("field 'Span.bytes' borrows local 'buf' declared at line 8", r2.stderr)

        # 3. #lease escape of view-holding struct via outer assignment reports E0928
        p_lease = self.write(
            "r3_lease_struct.coax",
            """
Box :: struct { data: [8] u8; }
acq :: (b: [] Box) -> [] const u8 #effects(reads, traps) { return b[0].data[..]; }
rel :: (b: [] Box) #pure {}
Span :: struct { bytes: [] const u8; }
make_span :: (xs: [] const u8) -> Span #pure { return Span.{ bytes = xs }; }

bad_lease :: (b: [] Box) -> u8 #effects(reads, traps) {
  escaped: Span;
  #lease view read = acq(b) release rel(b) {
    escaped = make_span(view);
  }
  return escaped.bytes[0];
}
""",
        )
        r3 = run(COMPILER, "check", p_lease, "--library", ok=False)
        self.assertNotEqual(r3.returncode, 0)
        self.assertIn("error[E0928]", r3.stderr)
        self.assertIn("leased view 'view'", r3.stderr)

        # 4. Arena rewind / reset invalidates view-holding struct across transitive helpers with E0928
        arena_mod = ROOT / "lib/mem/arena.coax"
        p_arena = self.write(
            "r3_arena_epoch.coax",
            f'#load "{arena_mod}";\n'
            + """
Span :: struct { bytes: [] u8; }

alloc_span :: (arena: Arena, n: int) -> Result(Span, ArenaErr) #effects(reads, writes, traps) {
  bs := try arena_alloc_bytes(arena, n);
  return Result(Span, ArenaErr).{ ok = Span.{ bytes = bs } };
}

wipe_arena :: (arena: Arena) #effects(reads, writes, traps) {
  arena_reset(arena);
}

bad_use_after_reset :: () -> Result(u8, ArenaErr) #effects(reads, writes, traps) {
  backing: [32] u8;
  st: [1] ArenaState;
  arena := arena_init(backing[..], st[..]);
  span := try alloc_span(arena, 8);
  span.bytes[0] = 42;
  wipe_arena(arena);
  return Result(u8, ArenaErr).{ ok = span.bytes[0] };
}
""",
        )
        r4 = run(COMPILER, "check", p_arena, "--library", ok=False)
        self.assertNotEqual(r4.returncode, 0)
        self.assertIn("error[E0928]", r4.stderr)
        self.assertIn("arena 'arena'", r4.stderr)

    def test_stdlib_slab_and_arena_modules_pass_checks(self):
        run(COMPILER, "test", ROOT / "lib/mem/slab.coax", "--library")
        run(COMPILER, "test", ROOT / "lib/mem/arena.coax", "--library")


if __name__ == "__main__":
    unittest.main()
