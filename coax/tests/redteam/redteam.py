#!/usr/bin/env python3
# Firm reason: 2 (test harness: adversarial red-team suite for Trojan Source, comment boundaries, killer-hint tampering, and provenance tampering)
"""Adversarial compiler & specification red-team regression suite (#24).

Covers three trust boundaries against the real compiled coax binary:
  1. Trojan Source UTF-8 bidirectional control codepoints (E0112), \\xHH hex escapes,
     comment line-termination boundaries (lone CR/TAB vs LF/CRLF), NUL injection,
     and non-ASCII homoglyph identifiers (E0107).
  2. Native mutation killer-hint tampering (--native --killers FILE): forged,
     truncated, garbage, out-of-range, wrong-killer, and duplicate hint files
     never alter mutant survival/kill verdicts or exit status.
  3. Build provenance & release-metadata tampering: single-bit/single-byte flips
     in staged compiler/helper binaries, provenance.record, compiler sources
     (fingerprint / source-fingerprint), and release-status.json are refused.
"""
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from notes import OptimizationNotesTests  # noqa: E402,F401

COAX_DIR = Path(__file__).resolve().parents[2]
REPO_ROOT = COAX_DIR.parent
COAX = Path(os.environ.get("COAX_TEST_COMPILER", os.environ.get("COAX", COAX_DIR / "bin/coax"))).resolve()
PROVENANCE_SH = COAX_DIR / "provenance.sh"

# All 10 Trojan Source UTF-8 bidirectional override, embedding, isolate, and mark sequences.
BIDI_CODEPOINTS = (
    ("U+202A_LRE", b"\xe2\x80\xaa"),
    ("U+202B_RLE", b"\xe2\x80\xab"),
    ("U+202C_PDF", b"\xe2\x80\xac"),
    ("U+202D_LRO", b"\xe2\x80\xad"),
    ("U+202E_RLO", b"\xe2\x80\xae"),
    ("U+2066_LRI", b"\xe2\x81\xa6"),
    ("U+2067_RLI", b"\xe2\x81\xa7"),
    ("U+2068_FSI", b"\xe2\x81\xa8"),
    ("U+2069_PDI", b"\xe2\x81\xa9"),
    ("U+061C_ALM", b"\xd8\x9c"),
)

RELEASE_DOCUMENTS = (
    "coax/README.md",
    "coax/spec.md",
    "coax/ROADMAP.md",
    "coax/STATUS.md",
    "coax/release-status.json",
    "coax/CHANGELOG.md",
    "books/coax/appendix-a-keywords.md",
    "books/coax/appendix-b-error-codes.md",
    "books/coax/ch01-getting-started.md",
    "books/coax/ch06-memory.md",
    "books/coax/ch27-inside-coax0.md",
    "books/coax/ch28-road-ahead.md",
    "books/coax/ch10-organizing-programs.md",
    "coax/generated/current.md",
    "coax/generated/version-example.md",
)


def run_cmd(args, *, env=None, timeout=60):
    run_env = {**os.environ, "COAX_JOBS_QUIET": "1"} if env is None else {"COAX_JOBS_QUIET": "1", **env}
    return subprocess.run([str(a) for a in args], capture_output=True, text=True, env=run_env, timeout=timeout)


class TrojanSourceAndLexerRedTeam(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="coax-redteam-lex-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()

    def write_bytes(self, name: str, data: bytes) -> Path:
        path = self.base / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def check_json(self, path: Path):
        res = run_cmd([COAX, "check", path, "--json"])
        records = [json.loads(line) for line in res.stderr.splitlines() if line.strip()]
        return res.returncode, records

    def assert_bidi_rejected(self, path: Path, label: str):
        rc, records = self.check_json(path)
        self.assertNotEqual(rc, 0, f"{label}: expected E0112 failure, but check succeeded")
        bidi_errors = [r for r in records if r.get("code") == "E0112"]
        self.assertTrue(bidi_errors, f"{label}: expected E0112 in diagnostics, got {records}")
        self.assertIn("bidirectional Unicode control character", bidi_errors[0].get("message", ""))

    def test_bidi_rejected_in_line_comments(self):
        for name, seq in BIDI_CODEPOINTS:
            with self.subTest(codepoint=name):
                src = (
                    b"main :: () {\n"
                    b"  admin := false;\n"
                    b"  // check " + seq + b" if admin { return; }\n"
                    b"  #assert !admin;\n"
                    b"}\n"
                )
                path = self.write_bytes(f"line_{name}.coax", src)
                self.assert_bidi_rejected(path, f"line comment {name}")

    def test_bidi_rejected_in_block_and_nested_comments(self):
        for name, seq in BIDI_CODEPOINTS:
            with self.subTest(codepoint=name):
                block_src = (
                    b"main :: () {\n"
                    b"  x := 1;\n"
                    b"  /* begin " + seq + b" */ x = 2; /* end */\n"
                    b"  #assert x == 2;\n"
                    b"}\n"
                )
                self.assert_bidi_rejected(self.write_bytes(f"block_{name}.coax", block_src), f"block comment {name}")

                nested_src = (
                    b"/* outer /* inner " + seq + b" still comment */ outer tail */\n"
                    b"main :: () {}\n"
                )
                self.assert_bidi_rejected(self.write_bytes(f"nested_{name}.coax", nested_src), f"nested block comment {name}")

    def test_bidi_rejected_in_raw_strings(self):
        for name, seq in BIDI_CODEPOINTS:
            with self.subTest(codepoint=name):
                str_src = (
                    b"main :: () {\n"
                    b'  role := "user' + seq + b' == admin";\n'
                    b"  #assert role.count > 0;\n"
                    b"}\n"
                )
                self.assert_bidi_rejected(self.write_bytes(f"string_{name}.coax", str_src), f"string literal {name}")

    def test_bidi_rejected_in_top_level_and_char_literals(self):
        for name, seq in BIDI_CODEPOINTS:
            with self.subTest(codepoint=name):
                top_src = seq + b" main :: () {}\n"
                self.assert_bidi_rejected(self.write_bytes(f"top_{name}.coax", top_src), f"top-level {name}")

                char_src = b"main :: () { c := '" + seq + b"'; #assert c == 0; }\n"
                self.assert_bidi_rejected(self.write_bytes(f"char_{name}.coax", char_src), f"char literal {name}")

    def test_explicit_hex_escape_decodes_exact_bytes_at_compile_and_run_time(self):
        src = (
            b'#import "Basic";\n'
            b"check_bytes :: () -> bool #effects(all) {\n"
            b'  s := "\\xe2\\x80\\xae\\xd8\\x9c\\x00\\x7f\\xff\\xAB";\n'
            b"  return s.count == 9 && s[0] == 0xe2 && s[1] == 0x80 && s[2] == 0xae &&\n"
            b"         s[3] == 0xd8 && s[4] == 0x9c && s[5] == 0x00 && s[6] == 0x7f &&\n"
            b"         s[7] == 0xff && s[8] == 0xab;\n"
            b"}\n"
            b'#test "hex escapes decode exact UTF-8 and binary bytes" {\n'
            b"  #assert check_bytes();\n"
            b"}\n"
            b"main :: () {\n"
            b'  rlo := "\\xe2\\x80\\xae";\n'
            b'  print("% % % %\\n", rlo.count, rlo[0], rlo[1], rlo[2]);\n'
            b"  #assert check_bytes();\n"
            b"}\n"
        )
        path = self.write_bytes("hex_ok.coax", src)
        t = run_cmd([COAX, "test", path])
        self.assertEqual(t.returncode, 0, t.stdout + t.stderr)
        for flags in ([], ["--release"]):
            r = run_cmd([COAX, "run", path, *flags])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout, "3 226 128 174\n")

        for idx, bad in enumerate([b'"\\x"', b'"\\x1"', b'"\\x1g"', b'"\\xg1"']):
            bad_path = self.write_bytes(f"hex_bad_{idx}.coax", b"main :: () { s := " + bad + b"; }\n")
            rc, records = self.check_json(bad_path)
            self.assertNotEqual(rc, 0)
            self.assertTrue(any(rec.get("code") == "E0105" for rec in records), records)

    def test_comment_boundaries_cr_tab_crlf_nul_and_homoglyphs(self):
        # Lone \r (0x0D) and \t (0x09) inside // MUST NOT terminate the line comment or execute smuggled code.
        smuggled = (
            b'#import "Basic";\n'
            b"main :: () {\n"
            b"  x := 42;\n"
            b"  // comment with lone CR and TAB\rx = 999;\tx = 888;\r\tx = 777;\n"
            b'  print("%\\n", x);\n'
            b"}\n"
        )
        smuggled_path = self.write_bytes("cr_tab_comment.coax", smuggled)
        for flags in ([], ["--release"]):
            r = run_cmd([COAX, "run", smuggled_path, *flags])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout, "42\n")

        # Invalid tokens after lone \r on a // line stay commented out; \r\n ends cleanly at \n.
        crlf_src = (
            b'#import "Basic";\r\n'
            b"// lone CR keeps invalid syntax commented: \r $$$ @@@ ~~~\r\n"
            b"main :: () {\r\n"
            b"  v := 1;\r\n"
            b"  // CRLF ends comment at LF\r\n"
            b"  v = 19;\r\n"
            b'  print("%\\n", v);\r\n'
            b"}\r\n"
        )
        crlf_path = self.write_bytes("crlf_comment.coax", crlf_src)
        r = run_cmd([COAX, "run", crlf_path])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "19\n")

        # Raw NUL byte (0x00) outside strings is rejected with E0108.
        for idx, nul_src in enumerate([b"\x00main :: () {}\n", b"main :: () {\x00}\n"]):
            rc, records = self.check_json(self.write_bytes(f"nul_{idx}.coax", nul_src))
            self.assertNotEqual(rc, 0)
            self.assertTrue(any(rec.get("code") == "E0108" for rec in records), records)

        # Cyrillic/Greek homoglyph identifiers are rejected with E0107 (ASCII-only identifier rule).
        homoglyphs = [
            ("cyrillic_a_main", b"m\xd0\xb0in :: () {}\n"),
            ("greek_omicron_ident", b"all\xce\xbfw :: () -> bool #effects(all) { return true; }\nmain :: () {}\n"),
            ("cyrillic_e_keyword", b"main :: () { x := tru\xd0\xb5; }\n"),
        ]
        for label, h_src in homoglyphs:
            with self.subTest(homoglyph=label):
                rc, records = self.check_json(self.write_bytes(f"{label}.coax", h_src))
                self.assertNotEqual(rc, 0)
                self.assertTrue(any(rec.get("code") == "E0107" for rec in records), records)


class MutantKillerHintTamperingRedTeam(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="coax-redteam-mut-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()

    def mutate(self, source: Path, *extra_args):
        return run_cmd([COAX, "mutate", source, "--jobs", "2", *extra_args], timeout=120)

    def exercise_tampered_killers(self, source: Path, expect_zero_exit: bool):
        baseline = self.mutate(source)
        if expect_zero_exit:
            self.assertEqual(baseline.returncode, 0, baseline.stdout + baseline.stderr)
            self.assertIn("0 survived", baseline.stdout)
        else:
            self.assertNotEqual(baseline.returncode, 0, baseline.stdout + baseline.stderr)
            self.assertNotIn("0 survived", baseline.stdout)

        clean_killers = self.base / f"{source.stem}_clean.killers"
        native_clean = self.mutate(source, "--native", "--killers", clean_killers)
        self.assertEqual((native_clean.returncode, native_clean.stdout), (baseline.returncode, baseline.stdout), native_clean.stderr)
        self.assertTrue(clean_killers.exists())
        recorded_lines = clean_killers.read_text().splitlines()
        self.assertGreater(len(recorded_lines), 0)

        wrong_check = f"{source}\tweak"
        misdirected = "\n".join(
            "\t".join(line.split("\t")[:4]) + "\t" + wrong_check
            for line in recorded_lines
            if len(line.split("\t")) >= 6
        ) + f"\n{source}\tloose\t0\t'>' became '>='\t{source}\tstrong\n"

        duplicated = "\n".join(recorded_lines + recorded_lines[::-1]) + "\n" + misdirected

        payloads = {
            "empty": b"",
            "truncated": recorded_lines[0][:12].encode("utf-8"),
            "garbage_tokens": b"not_a_key\n\x00\xffbad\tline\na\tb\tc\td\te\tf\n123\t456\tnot_an_int\top\tu\tc\n",
            "negative_and_huge_indices": (
                f"{source}\tgate\t-1\t'>' became '>='\t{source}\tstrong\n"
                f"{source}\tgate\t999999\t'>' became '>='\t{source}\tstrong\n"
                f"{source}\tgate\t18446744073709551615\t'+' became '-'\t{source}\tweak\n"
            ).encode("utf-8"),
            "wrong_killer_checks": misdirected.encode("utf-8"),
            "duplicate_conflicting_entries": duplicated.encode("utf-8"),
        }

        for name, raw_bytes in payloads.items():
            with self.subTest(source=source.name, payload=name):
                tampered_file = self.base / f"{source.stem}_{name}.killers"
                tampered_file.write_bytes(raw_bytes)
                got = self.mutate(source, "--native", "--killers", tampered_file)
                self.assertEqual(
                    (got.returncode, got.stdout),
                    (baseline.returncode, baseline.stdout),
                    f"Tampered --killers ({name}) altered mutation verdict!\nstderr:\n{got.stderr}",
                )

    def test_tampered_killers_never_change_verdicts_for_zero_or_nonzero_survivors(self):
        all_killed = self.base / "all_killed.coax"
        all_killed.write_text(
            "#authority;\n"
            "gate :: (x: int) -> int #export_c #effects(all) {\n"
            "  if x > 5 { return x * 2 + 1; }\n"
            "  return 0;\n"
            "}\n"
            '#test "weak" { #assert gate(0) == 0; }\n'
            '#test "strong" { #assert gate(5) == 0 && gate(6) == 13 && gate(7) == 15; }\n'
        )
        self.exercise_tampered_killers(all_killed, expect_zero_exit=True)

        one_survivor = self.base / "one_survivor.coax"
        one_survivor.write_text(
            "#authority;\n"
            "gate :: (x: int) -> int #export_c #effects(all) {\n"
            "  if x > 5 { return x + 3; }\n"
            "  return 0;\n"
            "}\n"
            "loose :: (x: int) -> int #export_c #effects(all) {\n"
            "  if x > 10 { return 1; }\n"
            "  return 0;\n"
            "}\n"
            '#test "weak" { #assert gate(0) == 0 && loose(0) == 0; }\n'
            '#test "strong" { #assert gate(5) == 0 && gate(6) == 9 && loose(20) == 1; }\n'
        )
        self.exercise_tampered_killers(one_survivor, expect_zero_exit=False)


class ProvenanceTamperingRedTeam(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shared_tmp = tempfile.TemporaryDirectory(prefix="coax-redteam-prov-helper-")
        cls.addClassCleanup(cls.shared_tmp.cleanup)
        cls.shared_dir = Path(cls.shared_tmp.name).resolve()
        cls.helper = cls.shared_dir / "provenance-check"
        c_file = cls.shared_dir / "provenance.c"
        h_file = cls.shared_dir / "provenance.h"
        with c_file.open("w") as out:
            subprocess.run(
                [str(COAX), "c", str(COAX_DIR / "lib/compiler/provenance.coax"), "--library", "--header", str(h_file)],
                stdout=out,
                check=True,
                timeout=60,
            )
        subprocess.run(
            [os.environ.get("CC", "cc"), "-std=c11", "-O1", "-I", str(cls.shared_dir), str(c_file), str(COAX_DIR / "provenance-bridge.c"), "-o", str(cls.helper)],
            check=True,
            timeout=60,
        )

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="coax-redteam-prov-")
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name).resolve()
        self.tree = self.dir / "repo"
        (self.tree / "coax").mkdir(parents=True)
        (self.tree / "scripts").mkdir()
        for sub in ("src", "bootstrap", "lib/compiler", "lib/proto"):
            shutil.copytree(COAX_DIR / sub, self.tree / "coax" / sub)
        (self.tree / "coax/lib/crypto").mkdir()
        shutil.copy2(COAX_DIR / "lib/crypto/sha256-kernel.coax", self.tree / "coax/lib/crypto/sha256-kernel.coax")
        for script_name in (
            "build.sh",
            "bootstrap-build.sh",
            "bootstrap-mutation-shards.sh",
            "mutation-gate.sh",
            "check-proto-cap.sh",
            "provenance.sh",
            "provenance-bridge.c",
            "release.coax",
            "release-model.coax",
            "changelog.coax",
            "changelog-model.coax",
            "changelog-bridge.c",
        ):
            shutil.copy2(COAX_DIR / script_name, self.tree / "coax" / script_name)
        for doc in RELEASE_DOCUMENTS:
            dst = self.tree / doc
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / doc, dst)
        shutil.copy2(REPO_ROOT / "scripts/coax-release.sh", self.tree / "scripts/coax-release.sh")

        self.staged = self.dir / "staged"
        self.staged.mkdir()
        self.binary = self.staged / "coax"
        self.binary.write_bytes(b"\xcf\xfa\xed\xfecompiler-binary-fixture-payload")
        self.binary.chmod(0o755)
        self.helper_copy = self.staged / "provenance-check"
        shutil.copy2(self.helper, self.helper_copy)
        self.record = self.staged / "provenance.record"

        fp = run_cmd([PROVENANCE_SH, "fingerprint", self.tree])
        self.assertEqual(fp.returncode, 0, fp.stderr)
        self.fingerprint = fp.stdout.strip()
        sfp = run_cmd([PROVENANCE_SH, "source-fingerprint", self.tree])
        self.assertEqual(sfp.returncode, 0, sfp.stderr)
        self.source_fingerprint = sfp.stdout.strip()

        w = run_cmd([PROVENANCE_SH, "write", self.tree, self.binary, self.helper_copy, self.record, self.fingerprint])
        self.assertEqual(w.returncode, 0, w.stderr)

    def flip_bit(self, path: Path, offset: int = 0, mask: int = 0x01):
        raw = bytearray(path.read_bytes())
        raw[offset] ^= mask
        path.write_bytes(bytes(raw))

    def test_single_bit_tamper_in_binary_helper_record_sources_and_release_status(self):
        # Clean baseline passes verify.
        ok = run_cmd([PROVENANCE_SH, "verify", self.tree, self.binary, self.helper_copy, self.record])
        self.assertEqual(ok.returncode, 0, ok.stderr)

        # 1. Single-bit flip in staged compiler binary fails verify and refuses install.
        orig_bin = self.binary.read_bytes()
        self.flip_bit(self.binary, len(orig_bin) // 2, 0x01)
        bad_bin = run_cmd([PROVENANCE_SH, "verify", self.tree, self.binary, self.helper_copy, self.record])
        self.assertNotEqual(bad_bin.returncode, 0)
        bad_install = run_cmd([PROVENANCE_SH, "install", self.tree, self.staged])
        self.assertNotEqual(bad_install.returncode, 0)
        self.assertFalse((self.tree / "coax/bin/coax").exists())
        self.binary.write_bytes(orig_bin)

        # 2. Single-bit flip in provenance-check helper binary fails verify before execution.
        orig_helper = self.helper_copy.read_bytes()
        self.flip_bit(self.helper_copy, len(orig_helper) // 2, 0x01)
        bad_helper = run_cmd([PROVENANCE_SH, "verify", self.tree, self.binary, self.helper_copy, self.record])
        self.assertNotEqual(bad_helper.returncode, 0)
        self.helper_copy.write_bytes(orig_helper)

        # 3. Single-nibble flip in provenance.record lines (input, binary, helper digests) fails verify.
        orig_rec = self.record.read_text()
        lines = orig_rec.splitlines()
        self.assertEqual(len(lines), 4)
        for line_idx in (1, 2, 3):
            tampered_lines = list(lines)
            digest = tampered_lines[line_idx]
            flipped_char = "1" if digest[0] == "0" else "0"
            tampered_lines[line_idx] = flipped_char + digest[1:]
            self.record.write_text("\n".join(tampered_lines) + "\n")
            bad_rec = run_cmd([PROVENANCE_SH, "verify", self.tree, self.binary, self.helper_copy, self.record])
            self.assertNotEqual(bad_rec.returncode, 0, f"Record tamper at line {line_idx} was not rejected")
        self.record.write_text(orig_rec)

        # 4. Single-byte tamper in compiler source changes source-fingerprint and fails verify.
        lex_src = self.tree / "coax/lib/compiler/lexer.coax"
        orig_lex = lex_src.read_bytes()
        lex_src.write_bytes(orig_lex + b" ")
        new_sfp = run_cmd([PROVENANCE_SH, "source-fingerprint", self.tree])
        self.assertEqual(new_sfp.returncode, 0)
        self.assertNotEqual(new_sfp.stdout.strip(), self.source_fingerprint)
        bad_src = run_cmd([PROVENANCE_SH, "verify", self.tree, self.binary, self.helper_copy, self.record])
        self.assertNotEqual(bad_src.returncode, 0)
        lex_src.write_bytes(orig_lex)

        # 5. Single-byte tamper in release-status.json is caught by scripts/coax-release.sh --check.
        rel_env = {"COAX_RELEASE_COMPILER": str(COAX)}
        clean_rel = run_cmd([self.tree / "scripts/coax-release.sh", "--check"], env=rel_env, timeout=120)
        self.assertEqual(clean_rel.returncode, 0, clean_rel.stdout + clean_rel.stderr)
        status_json = self.tree / "coax/release-status.json"
        orig_status = status_json.read_bytes()
        self.flip_bit(status_json, len(orig_status) // 2, 0x01)
        bad_rel = run_cmd([self.tree / "scripts/coax-release.sh", "--check"], env=rel_env, timeout=120)
        self.assertNotEqual(bad_rel.returncode, 0)
        status_json.write_bytes(orig_status)


if __name__ == "__main__":
    unittest.main()
