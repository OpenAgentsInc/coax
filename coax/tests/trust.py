#!/usr/bin/env python3
# Firm reason: 2 (test harness: independent JSON schema, TCB reachability and comment-extraction oracle for coax.trust.v1)
"""Focused CLI, schema, determinism and refusal checks for `coax deps --trust` (`coax.trust.v1`)."""

from pathlib import Path
import hashlib
import json
import os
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


class TrustManifestCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="coax-trust-cli-")
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)

    def test_pure_authority_unit_has_zero_tcb_assumptions(self):
        unit = self.work / "pure_policy.coax"
        unit.write_text(
            '#module "test.pure";\n'
            "#authority;\n"
            "helper_nonneg :: (a: int) -> bool #pure {\n"
            "  return a >= 0;\n"
            "}\n"
            "admit_amount :: (amount: int, cap: int) -> bool #export_c #effects(traps) {\n"
            "  if !helper_nonneg(amount) || amount == 0 || cap <= 0 { return false; }\n"
            "  return amount + 0 <= cap;\n"
            "}\n"
            '#test "admit_amount bounds" {\n'
            "  #assert admit_amount(10, 20) && !admit_amount(-1, 20) && !admit_amount(0, 20) && !admit_amount(25, 20) && !admit_amount(5, 0);\n"
            "}\n"
        )
        r = command([COMPILER, "deps", unit, "--library", "--trust"])
        self.assertEqual(r.returncode, 0, r.stderr)
        doc = json.loads(r.stdout)

        self.assertEqual(doc["schema"], "coax.trust.v1")
        self.assertTrue(doc["compiler"]["version"].startswith("coax0 "))
        self.assertEqual(
            doc["compiler"]["sha256"],
            hashlib.sha256(COMPILER.read_bytes()).hexdigest(),
        )
        self.assertEqual(doc["profile"], {"arithmetic": "checked"})
        self.assertEqual([x["name"] for x in doc["roots"]], ["admit_amount"])
        root0 = doc["roots"][0]
        self.assertTrue(root0["export_c"])
        self.assertTrue(root0["authority"])
        self.assertFalse(root0["generic_instance"])
        self.assertEqual(root0["effects"], ["traps"])
        self.assertEqual(root0["reachable_procedures"], 2)
        self.assertFalse(root0["reachable_recursion"])

        self.assertEqual(len(doc["sources"]), 1)
        src0 = doc["sources"][0]
        self.assertEqual(src0["path"], str(unit.resolve()))
        self.assertEqual(src0["sha256"], hashlib.sha256(unit.read_bytes()).hexdigest())
        self.assertTrue(src0["authority"])
        self.assertEqual(src0["module"], "test.pure")
        self.assertEqual(src0["arithmetic"], "checked")
        self.assertIsNone(src0["package"])
        self.assertEqual(doc["packages"], [])

        self.assertEqual(doc["foreign_assumptions"], [])
        self.assertEqual(doc["allowed_syscalls_union"], [])
        self.assertEqual(doc["unsafe_blocks"], [])
        self.assertEqual(doc["arithmetic_exemptions"], [])
        self.assertEqual(doc["equivalent_mutants"], [])
        self.assertEqual(
            doc["summary"],
            {
                "root_count": 1,
                "reachable_procedures": 2,
                "authority_procedures": 2,
                "foreign_count": 0,
                "unsafe_count": 0,
                "wrapping_units": 0,
                "equivalent_mutant_count": 0,
            },
        )

    def test_foreign_reachability_generics_defer_shortest_witness_and_unreachable_exclusion(self):
        lib = self.work / "lib.coax"
        lib.write_text(
            "dead_c :: (fd: s32) #foreign #effects(foreign, io);\n"
            "dead_helper :: () #effects(foreign, io) { dead_c(3); }\n"
            "defer_c :: (buf: [] const u8) -> s64 #foreign #effects(foreign, reads);\n"
            "cleanup :: (buf: [] const u8) #effects(foreign, reads) { _ = defer_c(buf); }\n"
        )
        entry = self.work / "entry.coax"
        entry.write_text(
            '#load "lib.coax";\n'
            "direct_c :: (x: int) -> int #foreign #effects(foreign) #stack_bound(256);\n"
            "generic_c :: (v: u64) -> bool #foreign #effects(clock, foreign);\n"
            "unused_generic :: (x: $T) { dead_c(0); }\n"
            "wrap_generic :: (x: $T) -> bool {\n"
            "  _ = x;\n"
            "  return generic_c(42);\n"
            "}\n"
            "mid :: (x: int) -> bool {\n"
            "  return wrap_generic(x);\n"
            "}\n"
            "slow :: (x: int) -> bool {\n"
            "  return mid(x);\n"
            "}\n"
            "entry :: () #export_c #effects(all) {\n"
            "  buf := [2] u8.[1, 2];\n"
            "  defer { cleanup(buf[..]); }\n"
            "  _ = direct_c(7);\n"
            "  _ = slow(1);\n"
            "  _ = mid(2);\n"
            "}\n"
        )
        r = command([COMPILER, "deps", entry, "--library", "--trust"])
        self.assertEqual(r.returncode, 0, r.stderr)
        doc = json.loads(r.stdout)

        names = [f["name"] for f in doc["foreign_assumptions"]]
        self.assertEqual(names, ["defer_c", "direct_c", "generic_c"])
        self.assertNotIn("dead_c", names)
        self.assertEqual(doc["summary"]["foreign_count"], 3)

        by_name = {f["name"]: f for f in doc["foreign_assumptions"]}
        self.assertEqual(by_name["direct_c"]["signature"], "(x: int) -> int")
        self.assertEqual(by_name["direct_c"]["effects"], ["foreign"])
        self.assertEqual(by_name["direct_c"]["stack_bound_bytes"], 256)
        self.assertEqual(by_name["direct_c"]["syscalls"], [])
        self.assertEqual(by_name["direct_c"]["witness_path"], ["entry", "direct_c"])

        self.assertEqual(by_name["defer_c"]["signature"], "(buf: [] const u8) -> int")
        self.assertEqual(by_name["defer_c"]["effects"], ["foreign", "reads"])
        self.assertIsNone(by_name["defer_c"]["stack_bound_bytes"])
        self.assertEqual(by_name["defer_c"]["witness_path"], ["entry", "cleanup", "defer_c"])
        self.assertEqual(by_name["defer_c"]["declaration"]["unit"], str(lib.resolve()))

        self.assertEqual(by_name["generic_c"]["signature"], "(v: u64) -> bool")
        self.assertEqual(by_name["generic_c"]["effects"], ["clock", "foreign"])
        self.assertEqual(
            by_name["generic_c"]["witness_path"],
            ["entry", "mid", "wrap_generic", "generic_c"],
        )

    def test_arithmetic_wrapping_exemption_reporting(self):
        unused = self.work / "unused.coax"
        unused.write_text("uncalled :: (x: int) -> int { return x + 1; }\n")
        entry = self.work / "wrap_entry.coax"
        entry.write_text(
            '#load "unused.coax";\n'
            "step :: (x: int) -> int #export_c #effects(all) {\n"
            "  return x + 1;\n"
            "}\n"
        )
        checked = json.loads(
            command([COMPILER, "deps", entry, "--library", "--trust"]).stdout
        )
        self.assertEqual(checked["profile"], {"arithmetic": "checked"})
        self.assertEqual(checked["arithmetic_exemptions"], [])
        self.assertEqual(checked["summary"]["wrapping_units"], 0)

        r = command(
            [COMPILER, "deps", entry, "--library", "--arithmetic", "wrapping", "--trust"]
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        wrapped = json.loads(r.stdout)
        self.assertEqual(wrapped["profile"], {"arithmetic": "wrapping"})
        self.assertTrue(all(s["arithmetic"] == "wrapping" for s in wrapped["sources"]))
        self.assertEqual(wrapped["summary"]["wrapping_units"], 1)
        self.assertEqual(len(wrapped["arithmetic_exemptions"]), 1)
        ex = wrapped["arithmetic_exemptions"][0]
        self.assertEqual(ex["unit"], str(entry.resolve()))
        self.assertEqual(ex["arithmetic"], "wrapping")
        self.assertEqual(ex["procedures"], ["step"])
        self.assertGreaterEqual(ex["overflow_sites"], 1)

    def test_equivalent_mutant_extraction_reasons_and_reachability(self):
        unit = self.work / "eq_mutants.coax"
        source_text = (
            "#authority;\n"
            "clamp0 :: (x: int) -> int #effects(all) {\n"
            '  msg := "// mutant: equivalent ignored inside string";\n'
            "  /* // mutant: equivalent ignored inside block comment */\n"
            "  if msg.count == 0 { return -1; }\n"
            "  if x <= 0 { return 0; } // mutant: equivalent (x == 0 returns 0 on both branches)\n"
            "  y := x + 0; // mutant: equivalent   \n"
            "  return y;\n"
            "}\n"
            "other_proc :: (x: int) -> int #effects(all) {\n"
            "  if x >= 0 { return x; } // mutant: equivalent (at zero x == -x)\n"
            "  return -x;\n"
            "}\n"
            '#test "cover authority procs" {\n'
            "  #assert clamp0(-3) == 0 && clamp0(0) == 0 && clamp0(5) == 5;\n"
            "  #assert other_proc(-4) == 4 && other_proc(0) == 0 && other_proc(7) == 7;\n"
            "}\n"
        )
        unit.write_text(source_text)
        lines = source_text.splitlines()
        line_with_reason = next(
            i for i, l in enumerate(lines, 1) if "returns 0 on both branches" in l
        )
        line_empty_reason = next(
            i for i, l in enumerate(lines, 1) if "y := x + 0;" in l
        )

        r = command([COMPILER, "deps", unit, "--library", "--trust", "--proc", "clamp0"])
        self.assertEqual(r.returncode, 0, r.stderr)
        doc = json.loads(r.stdout)

        self.assertEqual(doc["summary"]["equivalent_mutant_count"], 2)
        eqs = doc["equivalent_mutants"]
        self.assertEqual(len(eqs), 2)

        self.assertEqual(eqs[0]["unit"], str(unit.resolve()))
        self.assertEqual(eqs[0]["line"], line_with_reason)
        self.assertEqual(eqs[0]["procedure"], "clamp0")
        self.assertTrue(eqs[0]["has_reason"])
        self.assertIn("x == 0 returns 0 on both branches", eqs[0]["reason"])

        self.assertEqual(eqs[1]["unit"], str(unit.resolve()))
        self.assertEqual(eqs[1]["line"], line_empty_reason)
        self.assertEqual(eqs[1]["procedure"], "clamp0")
        self.assertFalse(eqs[1]["has_reason"])
        self.assertEqual(eqs[1]["reason"], "")

        # Without --proc, both clamp0 and other_proc are entry-unit roots (3 total markers, sorted by line).
        all_doc = json.loads(
            command([COMPILER, "deps", unit, "--library", "--trust"]).stdout
        )
        self.assertEqual(all_doc["summary"]["equivalent_mutant_count"], 3)
        self.assertEqual(
            [m["line"] for m in all_doc["equivalent_mutants"]],
            sorted(m["line"] for m in all_doc["equivalent_mutants"]),
        )

    def test_proc_filtering_determinism_and_refusals(self):
        unit = self.work / "filter.coax"
        unit.write_text(
            "c_log :: (v: int) #foreign #effects(foreign, io);\n"
            "pure_leaf :: (x: int) -> bool #pure { return x > 0; }\n"
            "impure_root :: (x: int) -> bool #export_c #effects(foreign, io) {\n"
            "  c_log(x);\n"
            "  return pure_leaf(x);\n"
            "}\n"
        )
        r_leaf = command(
            [COMPILER, "deps", unit, "--library", "--trust", "--proc", "pure_leaf"]
        )
        self.assertEqual(r_leaf.returncode, 0, r_leaf.stderr)
        leaf_doc = json.loads(r_leaf.stdout)
        self.assertEqual([x["name"] for x in leaf_doc["roots"]], ["pure_leaf"])
        self.assertEqual(leaf_doc["foreign_assumptions"], [])
        self.assertEqual(leaf_doc["summary"]["foreign_count"], 0)

        r1 = command([COMPILER, "deps", unit, "--library", "--trust"], env={"COAX_SERVE": "0"})
        r2 = command([COMPILER, "deps", unit, "--library", "--trust"], env={"COAX_SERVE": "0"})
        r3 = command([COMPILER, "deps", unit, "--library", "--trust"])
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertEqual(r1.stdout, r2.stdout)
        self.assertEqual(r1.stdout, r3.stdout)

        for bad_flags in [
            ("--trust", "--proc", "does_not_exist"),
            ("--trust", "--proc"),
            ("--trust", "--proc", ""),
            ("--trust", "--effects"),
            ("--effects", "--trust"),
            ("--trust", "--lowering"),
            ("--lowering", "--trust"),
            ("--trust", "--declarations"),
            ("--declarations", "--trust"),
            ("--trust", "--modules"),
            ("--modules", "--trust"),
            ("--trust", "--trust"),
            ("--proc", "pure_leaf"),
        ]:
            bad = command([COMPILER, "deps", unit, "--library", *bad_flags])
            self.assertNotEqual(bad.returncode, 0, bad_flags)
            self.assertEqual(bad.stdout, "", bad_flags)
            self.assertNotEqual(bad.stderr, "", bad_flags)

    def test_real_world_sov_custody_zero_foreign_tcb(self):
        custody = ROOT / "coax/lib/nostr/sov/custody.coax"
        r = command([COMPILER, "deps", custody, "--library", "--trust"])
        self.assertEqual(r.returncode, 0, r.stderr)
        doc = json.loads(r.stdout)

        self.assertEqual(doc["schema"], "coax.trust.v1")
        self.assertEqual(doc["foreign_assumptions"], [])
        self.assertEqual(doc["allowed_syscalls_union"], [])
        self.assertEqual(doc["unsafe_blocks"], [])
        self.assertEqual(doc["arithmetic_exemptions"], [])
        self.assertEqual(doc["summary"]["foreign_count"], 0)
        self.assertEqual(doc["summary"]["unsafe_count"], 0)
        self.assertEqual(doc["summary"]["wrapping_units"], 0)
        self.assertGreater(doc["summary"]["root_count"], 0)
        self.assertGreater(doc["summary"]["authority_procedures"], 0)

    def test_foreign_syscalls_and_allowed_syscalls_union_determinism(self):
        lib = self.work / "sys_lib.coax"
        lib.write_text(
            "#boundary;\n"
            "unused_exec :: () -> s32 #foreign #effects(foreign, io) #syscalls(execve);\n"
            "oa_read_exact :: (fd: s32, buf: [] u8) -> s64\n"
            "  #foreign #effects(foreign, io, writes) #stack_bound(128) #syscalls(pread64, read);\n"
            "oa_crc32 :: (buf: [] const u8) -> u32\n"
            "  #foreign #effects(foreign, reads) #syscalls();\n"
        )
        entry = self.work / "sys_entry.coax"
        entry.write_text(
            '#load "sys_lib.coax";\n'
            "#boundary;\n"
            "oa_poll_loop :: (fd: s32) -> s32\n"
            "  #foreign #effects(foreign, io) #syscalls(read, kqueue, epoll_pwait);\n"
            "serve :: (fd: s32, buf: [] u8) -> s64 #export_c #effects(all) {\n"
            "  _ = oa_crc32(buf);\n"
            "  _ = oa_poll_loop(fd);\n"
            "  return oa_read_exact(fd, buf);\n"
            "}\n"
        )
        r = command([COMPILER, "deps", entry, "--library", "--trust"])
        self.assertEqual(r.returncode, 0, r.stderr)
        doc = json.loads(r.stdout)

        by_name = {f["name"]: f for f in doc["foreign_assumptions"]}
        self.assertEqual(sorted(by_name.keys()), ["oa_crc32", "oa_poll_loop", "oa_read_exact"])
        self.assertNotIn("unused_exec", by_name)
        self.assertEqual(by_name["oa_crc32"]["syscalls"], [])
        self.assertEqual(by_name["oa_read_exact"]["syscalls"], ["pread64", "read"])
        self.assertEqual(by_name["oa_poll_loop"]["syscalls"], ["epoll_pwait", "kqueue", "read"])
        self.assertEqual(
            doc["allowed_syscalls_union"],
            ["epoll_pwait", "kqueue", "pread64", "read"],
        )

    def test_package_foreign_grants_and_refusals_in_trust_manifest(self):
        pkg_core = self.work / "pkg_core"
        pkg_ffi = self.work / "pkg_ffi"
        pkg_open = self.work / "pkg_open"
        app = self.work / "app"
        for d in (pkg_core, pkg_ffi, pkg_open, app):
            d.mkdir(parents=True, exist_ok=True)

        core_unit = pkg_core / "math.coax"
        core_unit.write_text(
            '#module "pkg.core";\n'
            "core_inc :: (x: int) -> int #effects(traps) { return x + 1; }\n"
        )
        ffi_unit = pkg_ffi / "pinned.coax"
        ffi_unit.write_text(
            "a_sym :: (x: s32) -> s32 #foreign #effects(foreign);\n"
            "z_sym :: (x: s32) -> s32 #foreign #effects(foreign);\n"
            "ffi_call :: (x: s32) -> s32 #effects(foreign) { return a_sym(x); }\n"
        )
        open_unit = pkg_open / "any.coax"
        open_unit.write_text(
            "open_sym :: (x: s64) -> s64 #foreign #effects(foreign);\n"
            "open_call :: (x: s64) -> s64 #effects(foreign) { return open_sym(x); }\n"
        )
        manifest = app / "coax.toml"
        manifest.write_text(
            "[packages]\n"
            'core = "../pkg_core"\n\n'
            "[packages.ffi]\n"
            'path = "../pkg_ffi"\n'
            "allow_foreign = true\n"
            'foreign_symbols = ["z_sym", "a_sym", "a_sym"]\n\n'
            "[packages.open_ffi]\n"
            'path = "../pkg_open"\n'
            "allow_foreign = true\n"
        )
        entry = app / "main.coax"
        entry.write_text(
            '#load "@core/math.coax";\n'
            '#load "@ffi/pinned.coax";\n'
            '#load "@open_ffi/any.coax";\n'
            "local_sym :: () -> s32 #foreign #effects(foreign);\n"
            "entry :: (x: s32) -> int #export_c #effects(all) {\n"
            "  _ = local_sym();\n"
            "  _ = open_call(cast(s64) x);\n"
            "  return core_inc(cast(int) ffi_call(x));\n"
            "}\n"
        )

        r = command([COMPILER, "deps", entry, "--library", "--trust"])
        self.assertEqual(r.returncode, 0, r.stderr)
        doc = json.loads(r.stdout)

        self.assertEqual(doc["profile"], {"arithmetic": "checked"})
        self.assertEqual(
            doc["packages"],
            [
                {
                    "name": "core",
                    "path": str(pkg_core.resolve()),
                    "allow_foreign": False,
                    "foreign_symbols": None,
                },
                {
                    "name": "ffi",
                    "path": str(pkg_ffi.resolve()),
                    "allow_foreign": True,
                    "foreign_symbols": ["a_sym", "z_sym"],
                },
                {
                    "name": "open_ffi",
                    "path": str(pkg_open.resolve()),
                    "allow_foreign": True,
                    "foreign_symbols": None,
                },
            ],
        )

        src_by_path = {s["path"]: s for s in doc["sources"]}
        self.assertIsNone(src_by_path[str(entry.resolve())]["package"])
        self.assertEqual(src_by_path[str(core_unit.resolve())]["package"], "core")
        self.assertEqual(src_by_path[str(ffi_unit.resolve())]["package"], "ffi")
        self.assertEqual(src_by_path[str(open_unit.resolve())]["package"], "open_ffi")

        fa_by_name = {f["name"]: f for f in doc["foreign_assumptions"]}
        self.assertEqual(sorted(fa_by_name.keys()), ["a_sym", "local_sym", "open_sym"])
        self.assertEqual(fa_by_name["a_sym"]["package"], "ffi")
        self.assertEqual(fa_by_name["open_sym"]["package"], "open_ffi")
        self.assertIsNone(fa_by_name["local_sym"]["package"])

        # Declaring an unpinned symbol in @ffi refuses coax deps --trust with E0617.
        ffi_unit.write_text(
            ffi_unit.read_text() + "unpinned_sym :: () #foreign #effects(foreign);\n"
        )
        bad = command([COMPILER, "deps", entry, "--library", "--trust"])
        self.assertNotEqual(bad.returncode, 0)
        self.assertEqual(bad.stdout, "")
        self.assertIn("E0617", bad.stderr)
        self.assertIn("unpinned_sym", bad.stderr)


if __name__ == "__main__":
    unittest.main()
