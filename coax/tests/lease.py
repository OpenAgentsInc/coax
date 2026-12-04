#!/usr/bin/env python3
# Firm reason: 2 (independent compiler, lease escape/conflict checker and native lifecycle oracle; no product implementation)
"""Verify scoped #lease blocks (S3a) across checker, evaluator, and C codegen."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
COMPILER = Path(os.environ.get("COAX_BIN", ROOT / "bin/coax"))

ADAPTER_PRELUDE = """
Adapter :: struct {
  data: [16] u8;
  acquires: int;
  releases: int;
  active_readers: int;
  active_writers: int;
  log: [16] u8;
  log_len: int;
}

log_event :: (a: [] Adapter, code: u8) #effects(reads, writes, traps) {
  if a[0].log_len < 16 {
    a[0].log[a[0].log_len] = code;
    a[0].log_len += 1;
  }
}

adapter_acquire_read :: (a: [] Adapter) -> [] const u8 #effects(reads, writes, traps) {
  a[0].acquires += 1;
  a[0].active_readers += 1;
  log_event(a, 1);
  return a[0].data[..];
}

adapter_release_read :: (a: [] Adapter) #effects(reads, writes, traps) {
  a[0].releases += 1;
  a[0].active_readers -= 1;
  log_event(a, 2);
}

adapter_acquire_write :: (a: [] Adapter) -> [] u8 #effects(reads, writes, traps) {
  a[0].acquires += 1;
  a[0].active_writers += 1;
  log_event(a, 3);
  return a[0].data[..];
}

adapter_release_write :: (a: [] Adapter) #effects(reads, writes, traps) {
  a[0].releases += 1;
  a[0].active_writers -= 1;
  log_event(a, 4);
}

adapter_requeue :: (a: [] Adapter) #effects(reads, writes, traps) {
  a[0].data[0] = 0;
}

adapter_submit_write :: (a: [] Adapter) #effects(reads, writes, traps) {
  a[0].data[1] = 0;
}

adapter_peek_readers :: (a: [] const Adapter) -> int #effects(reads, traps) {
  return a[0].active_readers;
}

checksum :: (xs: [] const u8) -> u64 #effects(reads, traps) {
  sum: u64 = 0;
  for i: 0..<xs.count {
    sum += cast(u64) xs[i];
  }
  return sum;
}

copy_out :: (dst: [] u8, src: [] const u8) #effects(reads, writes, traps) {
  n := ifx dst.count < src.count then dst.count else src.count;
  for i: 0..<n {
    dst[i] = src[i];
  }
}
"""


def run(*args, ok=True, timeout=60):
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=timeout)
    if ok and r.returncode != 0:
        raise AssertionError(f"command failed ({r.returncode}): {args}\nstdout:\n{r.stdout}\nstderr:\n{r.stderr}")
    return r


class ScopedLeaseBlocks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="coax-lease-")
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def write(self, name, text):
        p = self.dir / name
        p.write_text(text)
        return p

    def test_explain_lease_error_codes(self):
        for code in ("E0990", "E0991", "E0992", "E0993"):
            r = run(COMPILER, "explain", code)
            self.assertIn(code, r.stdout)

    def test_positive_adapter_lifecycle_evaluator_and_native_c(self):
        src = self.write(
            "lease_ok.coax",
            ADAPTER_PRELUDE
            + """
#import "Basic";

read_and_sum :: (a: [] Adapter) -> u64 #effects(reads, writes, traps) {
  total: u64 = 0;
  #lease view read = adapter_acquire_read(a) release adapter_release_read(a) {
    #assert adapter_peek_readers(a) == 1;
    total = checksum(view);
  }
  return total;
}

write_pattern :: (a: [] Adapter, base: u8) #effects(reads, writes, traps) {
  #lease dst write = adapter_acquire_write(a) release adapter_release_write(a) {
    for i: 0..<dst.count {
      dst[i] = base + cast(u8) i;
    }
  }
}

early_return_read :: (a: [] Adapter, want: u8) -> int #effects(reads, writes, traps) {
  #lease view read = adapter_acquire_read(a) release adapter_release_read(a) {
    for i: 0..<view.count {
      if view[i] == want {
        return i;
      }
    }
  }
  return -1;
}

loop_break_continue :: (a: [] Adapter) -> int #effects(reads, writes, traps) {
  hits := 0;
  for iter: 0..<6 {
    #lease view read = adapter_acquire_read(a) release adapter_release_read(a) {
      if iter == 1 || iter == 3 {
        continue;
      }
      if iter == 5 {
        break;
      }
      hits += cast(int) view[iter];
    }
  }
  return hits;
}

defer_runs_before_release :: (a: [] Adapter, early: bool) -> u8 #effects(reads, writes, traps) {
  out: [4] u8;
  #lease view read = adapter_acquire_read(a) release adapter_release_read(a) {
    defer {
      copy_out(out[..], view);
    }
    if early {
      return view[0];
    }
  }
  return out[1];
}

nested_read_read :: (a: [] Adapter) -> u64 #effects(reads, writes, traps) {
  sum: u64 = 0;
  #lease v1 read = adapter_acquire_read(a) release adapter_release_read(a) {
    #lease v2 read = adapter_acquire_read(a) release adapter_release_read(a) {
      #assert adapter_peek_readers(a) == 2;
      sum = checksum(v1) + checksum(v2);
    }
    #assert adapter_peek_readers(a) == 1;
  }
  return sum;
}

disjoint_targets :: (a: [] Adapter, b: [] Adapter) -> u64 #effects(reads, writes, traps) {
  #lease wa write = adapter_acquire_write(a) release adapter_release_write(a) {
    #lease wb write = adapter_acquire_write(b) release adapter_release_write(b) {
      wa[0] = 7;
      wb[0] = 9;
    }
  }
  return cast(u64) a[0].data[0] + cast(u64) b[0].data[0];
}

verify_all :: () -> int #export_c #effects(reads, writes, traps) {
  a: [1] Adapter;
  write_pattern(a[..], 10);
  #assert a[0].acquires == 1 && a[0].releases == 1 && a[0].active_writers == 0;
  #assert a[0].data[0] == 10 && a[0].data[15] == 25;

  s := read_and_sum(a[..]);
  #assert s == 280;
  #assert a[0].acquires == 2 && a[0].releases == 2 && a[0].active_readers == 0;

  idx := early_return_read(a[..], 14);
  #assert idx == 4;
  #assert a[0].acquires == 3 && a[0].releases == 3 && a[0].active_readers == 0;

  hits := loop_break_continue(a[..]);
  // iter 0 (10), iter 1 (continue), iter 2 (12), iter 3 (continue), iter 4 (14), iter 5 (break) => 36
  // 6 loop iterations entered #lease -> 6 acquires and 6 releases!
  #assert hits == 36;
  #assert a[0].acquires == 9 && a[0].releases == 9 && a[0].active_readers == 0;

  d1 := defer_runs_before_release(a[..], false);
  d2 := defer_runs_before_release(a[..], true);
  #assert d1 == 11 && d2 == 10;
  #assert a[0].acquires == 11 && a[0].releases == 11 && a[0].active_readers == 0;

  ns := nested_read_read(a[..]);
  #assert ns == 560;
  #assert a[0].acquires == 13 && a[0].releases == 13 && a[0].active_readers == 0;

  b: [1] Adapter;
  dt := disjoint_targets(a[..], b[..]);
  #assert dt == 16;
  #assert a[0].acquires == 14 && a[0].releases == 14 && a[0].active_writers == 0;
  #assert b[0].acquires == 1 && b[0].releases == 1 && b[0].active_writers == 0;
  return 1;
}

main :: () {
  rc := verify_all();
  print("LEASE_OK=%\\n", rc);
}

#test "lease adapter lifecycle in evaluator" {
  #assert verify_all() == 1;
}
""",
        )
        # 1. Verify in evaluator (coax test).
        run(COMPILER, "test", src)

        # 2. Verify in real native C executable (coax build + run).
        exe = self.dir / "lease_ok_bin"
        run(COMPILER, "build", src, "-o", exe)
        out = run(exe).stdout.strip()
        self.assertEqual(out, "LEASE_OK=1")

        # 3. Verify freestanding C emission compiles cleanly too (strip Basic/main).
        fs_src = self.write(
            "lease_fs.coax",
            ADAPTER_PRELUDE
            + """
fs_entry :: (a: [] Adapter) -> u64 #export_c #effects(reads, writes, traps) {
  #lease view read = adapter_acquire_read(a) release adapter_release_read(a) {
    return checksum(view);
  }
}
""",
        )
        c_text = run(COMPILER, "c", fs_src, "--freestanding", "--no-float", "--library").stdout
        self.assertIn("adapter_acquire_read", c_text)
        self.assertIn("adapter_release_read", c_text)

    def assert_refused(self, name: str, body: str, expected_code: str):
        p = self.write(name, ADAPTER_PRELUDE + body)
        r = run(COMPILER, "check", p, "--library", ok=False)
        self.assertNotEqual(r.returncode, 0, f"{name} unexpectedly succeeded")
        self.assertIn(f"error[{expected_code}]", r.stderr, f"{name}: expected {expected_code}, got:\n{r.stderr}")

    def test_negative_escapes_refused_with_E0991(self):
        # 1. Direct return of leased view
        self.assert_refused(
            "esc_ret.coax",
            """
f :: (a: [] Adapter) -> [] const u8 #effects(reads, writes, traps) {
  #lease view read = adapter_acquire_read(a) release adapter_release_read(a) {
    return view;
  }
}
""",
            "E0991",
        )
        # 2. Return subslice of leased view
        self.assert_refused(
            "esc_subslice.coax",
            """
f :: (a: [] Adapter) -> [] const u8 #effects(reads, writes, traps) {
  #lease view read = adapter_acquire_read(a) release adapter_release_read(a) {
    return view[0..<4];
  }
}
""",
            "E0991",
        )
        # 3. Return local alias of leased view
        self.assert_refused(
            "esc_alias.coax",
            """
f :: (a: [] Adapter) -> [] const u8 #effects(reads, writes, traps) {
  #lease view read = adapter_acquire_read(a) release adapter_release_read(a) {
    alias := view;
    return alias;
  }
}
""",
            "E0991",
        )
        # 4. Return record holding leased view
        self.assert_refused(
            "esc_record.coax",
            """
Holder :: struct { buf: [] const u8; }
f :: (a: [] Adapter) -> Holder #effects(reads, writes, traps) {
  #lease view read = adapter_acquire_read(a) release adapter_release_read(a) {
    h := Holder.{ buf = view[0..<4] };
    return h;
  }
}
""",
            "E0991",
        )
        # 5. Return via helper returning derived view
        self.assert_refused(
            "esc_helper_ret.coax",
            """
take4 :: (xs: [] const u8) -> [] const u8 #effects(reads, traps) { return xs[0..<4]; }
f :: (a: [] Adapter) -> [] const u8 #effects(reads, writes, traps) {
  #lease view read = adapter_acquire_read(a) release adapter_release_read(a) {
    sub := take4(view);
    return sub;
  }
}
""",
            "E0991",
        )
        # 6. Assign leased view to outer variable
        self.assert_refused(
            "esc_outer_var.coax",
            """
f :: (a: [] Adapter) -> u8 #effects(reads, writes, traps) {
  saved: [] const u8;
  #lease view read = adapter_acquire_read(a) release adapter_release_read(a) {
    saved = view;
  }
  return saved[0];
}
""",
            "E0991",
        )
        # 7. Store leased view into outer struct field
        self.assert_refused(
            "esc_outer_field.coax",
            """
Holder :: struct { buf: [] const u8; }
f :: (a: [] Adapter) -> u8 #effects(reads, writes, traps) {
  h: Holder;
  #lease view read = adapter_acquire_read(a) release adapter_release_read(a) {
    h.buf = view[0..<4];
  }
  return h.buf[0];
}
""",
            "E0991",
        )
        # 8. Store leased view into outer slice parameter
        self.assert_refused(
            "esc_outer_slice.coax",
            """
Holder :: struct { buf: [] const u8; }
f :: (a: [] Adapter, out: [] Holder) #effects(reads, writes, traps) {
  #lease view read = adapter_acquire_read(a) release adapter_release_read(a) {
    out[0].buf = view;
  }
}
""",
            "E0991",
        )
        # 9. Escape through sink procedure
        self.assert_refused(
            "esc_sink.coax",
            """
Holder :: struct { buf: [] const u8; }
stash :: (dst: [] Holder, v: [] const u8) #effects(reads, writes, traps) {
  dst[0].buf = v;
}
f :: (a: [] Adapter, out: [] Holder) #effects(reads, writes, traps) {
  #lease view read = adapter_acquire_read(a) release adapter_release_read(a) {
    stash(out, view);
  }
}
""",
            "E0991",
        )
        # 10. Escape via cast(string)
        self.assert_refused(
            "esc_string.coax",
            """
f :: (a: [] Adapter) -> string #effects(reads, writes, traps) {
  #lease view read = adapter_acquire_read(a) release adapter_release_read(a) {
    return cast(string) view;
  }
}
""",
            "E0991",
        )

    def test_negative_write_through_read_lease_refused_with_E0992(self):
        self.assert_refused(
            "write_read_direct.coax",
            """
f :: (a: [] Adapter) #effects(reads, writes, traps) {
  #lease view read = adapter_acquire_read(a) release adapter_release_read(a) {
    view[0] = 42;
  }
}
""",
            "E0992",
        )
        self.assert_refused(
            "write_read_subslice.coax",
            """
f :: (a: [] Adapter) #effects(reads, writes, traps) {
  #lease view read = adapter_acquire_read(a) release adapter_release_read(a) {
    sub := view[0..<4];
    sub[0] = 42;
  }
}
""",
            "E0992",
        )
        self.assert_refused(
            "write_lease_from_readonly.coax",
            """
f :: (a: [] Adapter) #effects(reads, writes, traps) {
  #lease view write = adapter_acquire_read(a) release adapter_release_read(a) {
    view[0] = 42;
  }
}
""",
            "E0992",
        )
        self.assert_refused(
            "reassign_lease_binding.coax",
            """
f :: (a: [] Adapter, other: [] u8) #effects(reads, writes, traps) {
  #lease view write = adapter_acquire_write(a) release adapter_release_write(a) {
    view = other;
  }
}
""",
            "E0992",
        )

    def test_negative_conflicts_and_in_block_release_refused_with_E0993(self):
        # 1. Explicit release inside active block
        self.assert_refused(
            "in_block_release.coax",
            """
f :: (a: [] Adapter) #effects(reads, writes, traps) {
  #lease view read = adapter_acquire_read(a) release adapter_release_read(a) {
    _ = view[0];
    adapter_release_read(a);
  }
}
""",
            "E0993",
        )
        # 2. Requeue / conflicting submit inside active block
        self.assert_refused(
            "in_block_requeue.coax",
            """
f :: (a: [] Adapter) #effects(reads, writes, traps) {
  #lease view read = adapter_acquire_read(a) release adapter_release_read(a) {
    _ = view[0];
    adapter_requeue(a);
  }
}
""",
            "E0993",
        )
        self.assert_refused(
            "in_block_submit.coax",
            """
f :: (a: [] Adapter) #effects(reads, writes, traps) {
  #lease view read = adapter_acquire_read(a) release adapter_release_read(a) {
    _ = view[0];
    adapter_submit_write(a);
  }
}
""",
            "E0993",
        )
        # 3. Direct mutation of leased target
        self.assert_refused(
            "direct_target_mutate.coax",
            """
f :: (a: [] Adapter) #effects(reads, writes, traps) {
  #lease view read = adapter_acquire_read(a) release adapter_release_read(a) {
    _ = view[0];
    a[0].data[0] = 9;
  }
}
""",
            "E0993",
        )
        # 4. Nested write inside read
        self.assert_refused(
            "nested_write_in_read.coax",
            """
f :: (a: [] Adapter) #effects(reads, writes, traps) {
  #lease r read = adapter_acquire_read(a) release adapter_release_read(a) {
    #lease w write = adapter_acquire_write(a) release adapter_release_write(a) {
      w[0] = r[0];
    }
  }
}
""",
            "E0993",
        )
        # 5. Nested read inside write
        self.assert_refused(
            "nested_read_in_write.coax",
            """
f :: (a: [] Adapter) #effects(reads, writes, traps) {
  #lease w write = adapter_acquire_write(a) release adapter_release_write(a) {
    #lease r read = adapter_acquire_read(a) release adapter_release_read(a) {
      w[0] = r[0];
    }
  }
}
""",
            "E0993",
        )
        # 6. Nested write inside write
        self.assert_refused(
            "nested_write_in_write.coax",
            """
f :: (a: [] Adapter) #effects(reads, writes, traps) {
  #lease w1 write = adapter_acquire_write(a) release adapter_release_write(a) {
    #lease w2 write = adapter_acquire_write(a) release adapter_release_write(a) {
      w1[0] = 1;
      w2[0] = 2;
    }
  }
}
""",
            "E0993",
        )

    def test_negative_malformed_lease_refused_with_E0990(self):
        self.assert_refused(
            "non_view_acquire.coax",
            """
get_num :: () -> int #pure { return 7; }
nop :: () #pure {}
f :: () #pure {
  #lease x read = get_num() release nop() {
    _ = x;
  }
}
""",
            "E0990",
        )
        self.assert_refused(
            "bad_mode.coax",
            """
f :: (a: [] Adapter) #effects(reads, writes, traps) {
  #lease view rw = adapter_acquire_read(a) release adapter_release_read(a) {
    _ = view[0];
  }
}
""",
            "E0990",
        )


if __name__ == "__main__":
    unittest.main()
