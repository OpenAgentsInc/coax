#!/usr/bin/env python3
# Firm reason: 2 (test harness: independent classic-BPF seccomp_data VM oracle and OS kernel Seatbelt/seccomp confinement harness for #32)
"""Diagnostics (E0717, E0718, E0719), deterministic sandbox emission, classic-BPF VM verification, and live OS kernel confinement checks (#32)."""

from pathlib import Path
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
COMPILER = Path(os.environ.get("COAX_TEST_COMPILER", ROOT / "coax/bin/coax")).resolve()
CC = os.environ.get("COAX_CC", "cc")

AUDIT_ARCH_X86_64 = 0xC000003E
AUDIT_ARCH_AARCH64 = 0xC00000B7
AUDIT_ARCH_I386 = 0x40000003

SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ERRNO_EPERM = 0x00050001
SECCOMP_RET_ALLOW = 0x7FFF0000


def run_cmd(args, *, env=None, cwd=None, timeout=120):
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
        cwd=str(cwd or ROOT),
        capture_output=True,
        text=True,
        timeout=timeout,
        env=run_env,
    )


def extract_bpf_filters(seccomp_h_text: str):
    """Extract x86_64 and aarch64 strict/eperm sock_filter arrays from generated <stem>.seccomp.h."""
    x64_pos = seccomp_h_text.index("#if defined(__x86_64__)")
    a64_pos = seccomp_h_text.index("#elif defined(__aarch64__)")
    else_pos = seccomp_h_text.index("#else", a64_pos)

    def parse_section(section: str):
        out = {}
        for name in (
            "coax_seccomp_filter_strict_",
            "coax_seccomp_filter_eperm_",
            "coax_seccomp_filter_strict_ro_",
            "coax_seccomp_filter_eperm_ro_",
        ):
            m = re.search(rf"\b{name}\[\d+\]\s*=\s*\{{(.*?)\}};", section, re.S)
            if not m:
                raise AssertionError(f"missing {name} in section")
            insns = []
            for row in re.finditer(r"\{\s*0x([0-9a-fA-F]+)u,\s*(\d+)u,\s*(\d+)u,\s*0x([0-9a-fA-F]+)u\s*\}", m.group(1)):
                insns.append((int(row.group(1), 16), int(row.group(2)), int(row.group(3)), int(row.group(4), 16)))
            out[name] = insns
        return out

    return {
        "linux-x86_64": parse_section(seccomp_h_text[x64_pos:a64_pos]),
        "linux-aarch64": parse_section(seccomp_h_text[a64_pos:else_pos]),
    }


def eval_seccomp_bpf(insns, *, nr: int, arch: int, args=(0, 0, 0, 0, 0, 0), ip: int = 0) -> int:
    """Independent classic-BPF VM executing over struct seccomp_data (64 bytes, little-endian)."""
    a0, a1, a2, a3, a4, a5 = [x & 0xFFFFFFFFFFFFFFFF for x in (list(args) + [0] * 6)[:6]]
    data = struct.pack("<iIQQQQQQQ", nr, arch, ip, a0, a1, a2, a3, a4, a5)
    acc = 0
    pc = 0
    steps = 0
    while 0 <= pc < len(insns):
        steps += 1
        if steps > 4096:
            raise AssertionError("BPF filter exceeded 4096 instructions")
        code, jt, jf, k = insns[pc]
        if code == 0x20:  # BPF_LD | BPF_W | BPF_ABS
            if k + 4 > len(data) or (k % 4) != 0:
                raise AssertionError(f"unaligned/oob seccomp_data read at offset {k}")
            acc = struct.unpack_from("<I", data, k)[0]
            pc += 1
        elif code == 0x15:  # BPF_JMP | BPF_JEQ | BPF_K
            pc += 1 + (jt if acc == k else jf)
        elif code == 0x45:  # BPF_JMP | BPF_JSET | BPF_K
            pc += 1 + (jt if (acc & k) != 0 else jf)
        elif code == 0x05:  # BPF_JMP | BPF_JA
            pc += 1 + k
        elif code == 0x06:  # BPF_RET | BPF_K
            return k
        else:
            raise AssertionError(f"unsupported classic BPF opcode 0x{code:04x}")
    raise AssertionError("BPF fell off end of program")


class SandboxConfinementTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="coax-sandbox-test-")
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name).resolve()

    def test_e0718_unknown_misplaced_duplicate_and_target_incompatible_syscalls(self):
        # Unknown syscall identifier
        bad_unknown = self.work / "bad_unknown.coax"
        bad_unknown.write_text(
            "#boundary;\n"
            "f :: () #foreign #effects(foreign) #syscalls(read, made_up_syscall);\n"
            "main :: () #effects(all) { f(); }\n"
        )
        r = run_cmd([COMPILER, "check", bad_unknown])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("error[E0718]", r.stderr)
        self.assertIn("made_up_syscall", r.stderr)

        # #syscalls on non-#foreign Coax procedure
        bad_coax = self.work / "bad_coax.coax"
        bad_coax.write_text("f :: () #syscalls(read) {}\nmain :: () { f(); }\n")
        r = run_cmd([COMPILER, "check", bad_coax])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("error[E0718]", r.stderr)

        # Target-incompatible syscalls under explicit --sandbox-target
        epoll_legacy = self.work / "epoll_legacy.coax"
        epoll_legacy.write_text(
            "#boundary;\n"
            "wait_ev :: () -> s32 #foreign #effects(foreign, io) #syscalls(epoll_wait);\n"
            "main :: () #effects(all) { _ = wait_ev(); }\n"
        )
        ok_x64 = run_cmd([COMPILER, "check", epoll_legacy, "--sandbox-target", "linux-x86_64"])
        self.assertEqual(ok_x64.returncode, 0, ok_x64.stderr)

        for bad_target in ("linux-aarch64", "darwin-arm64", "linux-riscv64"):
            bad_t = run_cmd([COMPILER, "check", epoll_legacy, "--sandbox-target", bad_target])
            self.assertNotEqual(bad_t.returncode, 0, bad_target)
            self.assertIn("error[E0718]", bad_t.stderr)

        kqueue_mac = self.work / "kqueue_mac.coax"
        kqueue_mac.write_text(
            "#boundary;\n"
            "kq :: () -> s32 #foreign #effects(foreign, io) #syscalls(kqueue, kevent_qos);\n"
            "main :: () #effects(all) { _ = kq(); }\n"
        )
        ok_mac = run_cmd([COMPILER, "check", kqueue_mac, "--sandbox-target", "darwin-arm64"])
        self.assertEqual(ok_mac.returncode, 0, ok_mac.stderr)
        bad_linux = run_cmd([COMPILER, "check", kqueue_mac, "--sandbox-target", "linux-x86_64"])
        self.assertNotEqual(bad_linux.returncode, 0)
        self.assertIn("error[E0718]", bad_linux.stderr)

    def test_e0717_missing_syscalls_on_reachable_foreign_only(self):
        lib = self.work / "lib_e0717.coax"
        lib.write_text(
            "#boundary;\n"
            "unreached_raw :: () #foreign #effects(foreign, io);\n"
            "reached_unannotated :: () #foreign #effects(foreign, io);\n"
            "reached_annotated :: () #foreign #effects(foreign) #syscalls(getpid);\n"
        )
        bad_app = self.work / "bad_e0717.coax"
        bad_app.write_text(
            '#load "lib_e0717.coax";\n'
            "mid :: () #effects(all) { reached_unannotated(); }\n"
            "main :: () #effects(all) { mid(); }\n"
        )
        for flag in (["--lock-syscalls"], ["--emit-sandbox", str(self.work / "sb_out")]):
            r = run_cmd([COMPILER, "check", bad_app, *flag])
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("error[E0717]", r.stderr)
            self.assertIn("reached_unannotated", r.stderr)
            self.assertIn("main -> mid -> reached_unannotated", r.stderr)

        good_app = self.work / "good_e0717.coax"
        good_app.write_text(
            '#load "lib_e0717.coax";\n'
            "main :: () #effects(all) { reached_annotated(); }\n"
        )
        sb_dir = self.work / "good_sb"
        r_ok = run_cmd([COMPILER, "check", good_app, "--emit-sandbox", sb_dir])
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
        self.assertTrue((sb_dir / "good_e0717.sandbox.json").is_file())

    def test_e0719_capability_confinement_blocks_ambient_io_and_allows_linear_handles(self):
        cap_path = ROOT / "coax/lib/sys/capabilities.coax"
        fs_path = ROOT / "coax/lib/sys/fs.coax"

        # 1. Confined unit declaring raw #foreign openat without #boundary; -> E0719
        bad_decl = self.work / "bad_decl.coax"
        bad_decl.write_text(
            f'#load "{cap_path}";\n'
            "evil_open :: (p: [] const u8) -> s32 #foreign #effects(foreign, io, reads) #syscalls(openat);\n"
            "main :: () {}\n"
        )
        r1 = run_cmd([COMPILER, "check", bad_decl])
        self.assertNotEqual(r1.returncode, 0)
        self.assertIn("error[E0719]", r1.stderr)
        self.assertIn("evil_open", r1.stderr)

        # 2. Confined unit calling ambient fs_read("/etc/passwd", ...) -> E0719
        bad_fs = self.work / "bad_fs.coax"
        bad_fs.write_text(
            f'#load "{cap_path}";\n'
            f'#load "{fs_path}";\n'
            "main :: () #effects(all) {\n"
            "  buf: [64] u8;\n"
            '  _ = fs_read("/etc/passwd", buf[..]);\n'
            "}\n"
        )
        r2 = run_cmd([COMPILER, "check", bad_fs])
        self.assertNotEqual(r2.returncode, 0)
        self.assertIn("error[E0719]", r2.stderr)
        self.assertIn("fs_read", r2.stderr)

        # 3. Non-main worker calling #boundary startup handle constructor without a capability -> E0719,
        #    while main adopting DirCap at startup and passing ref DirCap to worker succeeds!
        boundary = self.work / "cap_boundary.coax"
        boundary.write_text(
            "#boundary;\n"
            f'#load "{cap_path}";\n'
            "raw_open_dir :: (p: [] const u8) -> s32 #foreign #effects(foreign, io, reads) #syscalls(openat);\n"
            "raw_open_beneath :: (dfd: s32, rel: [] const u8) -> s32 #foreign #effects(foreign, io, reads) #syscalls(openat2, openat);\n"
            "raw_read :: (fd: s32, out: [] u8) -> s64 #foreign #effects(foreign, io, writes) #syscalls(read);\n"
            "raw_close :: (fd: s32) -> s32 #foreign #effects(foreign) #syscalls(close);\n"
            "boot_dir :: (path: string) -> Result(DirCap, CapErr) #effects(all) {\n"
            "  pbuf: [256] u8;\n"
            "  n := ifx path.count <= 256 then path.count else 256;\n"
            "  for i: 0..<n { pbuf[i] = path[i]; }\n"
            "  return cap_adopt_dir(raw_open_dir(pbuf[0..<n]));\n"
            "}\n"
            "open_in_dir :: (ref dir: DirCap, rel: string) -> Result(ReadOnlyFile, CapErr) #effects(all) {\n"
            "  try cap_validate_subpath(rel);\n"
            "  rbuf: [256] u8;\n"
            "  n := ifx rel.count <= 256 then rel.count else 256;\n"
            "  for i: 0..<n { rbuf[i] = rel[i]; }\n"
            "  return cap_open_readonly_at(dir, rel, raw_open_beneath(cap_dir_fd(dir), rbuf[0..<n]));\n"
            "}\n"
            "read_from_cap :: (ref f: ReadOnlyFile, buf: [] u8) -> s64 #effects(all) {\n"
            "  return raw_read(cap_readonly_fd(f), buf);\n"
            "}\n"
            "close_ro_cap :: (consume f: ReadOnlyFile) -> Result(void, CapErr) #effects(all) {\n"
            "  fd := cap_readonly_fd(f);\n"
            "  return cap_close_readonly(f, raw_close(fd));\n"
            "}\n"
            "close_dir_cap :: (consume d: DirCap) -> Result(void, CapErr) #effects(all) {\n"
            "  fd := cap_dir_fd(d);\n"
            "  return cap_close_dir(d, raw_close(fd));\n"
            "}\n"
        )

        bad_worker = self.work / "bad_worker.coax"
        bad_worker.write_text(
            '#load "cap_boundary.coax";\n'
            "sneaky_worker :: () -> Result(void, CapErr) #effects(all) {\n"
            '  d := try boot_dir("/etc");\n'
            "  return close_dir_cap(d);\n"
            "}\n"
            "main :: () #effects(all) { switch sneaky_worker() { case ok {} case err(e) {} } }\n"
        )
        r3 = run_cmd([COMPILER, "check", bad_worker])
        self.assertNotEqual(r3.returncode, 0)
        self.assertIn("error[E0719]", r3.stderr)
        self.assertIn("boot_dir", r3.stderr)

        good_cap_app = self.work / "good_cap_app.coax"
        good_cap_app.write_text(
            '#load "cap_boundary.coax";\n'
            "worker :: (ref d: DirCap) -> Result(s64, CapErr) #effects(all) {\n"
            '  f := try open_in_dir(d, "weights.bin");\n'
            "  buf: [16] u8;\n"
            "  n := read_from_cap(f, buf[..]);\n"
            "  try close_ro_cap(f);\n"
            "  return Result(s64, CapErr).{ ok = n };\n"
            "}\n"
            "run_app :: () -> Result(void, CapErr) #effects(all) {\n"
            "  return Result(void, CapErr).{ ok };\n"
            "}\n"
            "main :: () #effects(all) {\n"
            '  switch boot_dir("./models") {\n'
            "    case err(e) {}\n"
            "    case ok(d) {\n"
            "      _ = worker(d) or_else 0;\n"
            "      switch close_dir_cap(d) { case ok {} case err(e) {} }\n"
            "    }\n"
            "  }\n"
            "  switch run_app() { case ok {} case err(e) {} }\n"
            "}\n"
        )
        r4 = run_cmd([COMPILER, "check", good_cap_app, "--emit-sandbox", self.work / "cap_sb"])
        self.assertEqual(r4.returncode, 0, r4.stderr)

    def test_seccomp_bpf_bytecode_for_pure_and_readonly_capabilities(self):
        # 1. Pure compute binary (foreign_count == 0)
        pure = self.work / "pure_compute.coax"
        pure.write_text('main :: () { print("42\\n"); }\n')
        sb_dir = self.work / "pure_sb"
        r1 = run_cmd([COMPILER, "check", pure, "--emit-sandbox", sb_dir])
        r2 = run_cmd([COMPILER, "check", pure, "--emit-sandbox", self.work / "pure_sb_repeat"])
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertEqual(r2.returncode, 0, r2.stderr)

        # Determinism check across repeated emissions
        for ext in (".sandbox.json", ".seccomp.h", ".sb"):
            b1 = (sb_dir / f"pure_compute{ext}").read_bytes()
            b2 = (self.work / "pure_sb_repeat" / f"pure_compute{ext}").read_bytes()
            self.assertEqual(b1, b2, ext)

        trust_r = run_cmd([COMPILER, "deps", pure, "--trust"])
        self.assertEqual(trust_r.returncode, 0, trust_r.stderr)
        expected_trust_sha = hashlib.sha256(trust_r.stdout.encode("utf-8")).hexdigest()

        meta = json.loads((sb_dir / "pure_compute.sandbox.json").read_text())
        self.assertEqual(meta["schema"], "coax.sandbox.v1")
        self.assertEqual(meta["trust_manifest_sha256"], expected_trust_sha)
        self.assertEqual(meta["foreign_count"], 0)
        self.assertEqual(meta["allowed_syscalls_union"], [])
        self.assertFalse(meta["capabilities"]["fs_write"])
        self.assertFalse(meta["capabilities"]["net"])

        filters = extract_bpf_filters((sb_dir / "pure_compute.seccomp.h").read_text())
        x64_strict = filters["linux-x86_64"]["coax_seccomp_filter_strict_"]
        x64_eperm = filters["linux-x86_64"]["coax_seccomp_filter_eperm_"]
        a64_strict = filters["linux-aarch64"]["coax_seccomp_filter_strict_"]

        # Architecture spoofing (ia32 / cross-ABI) ALWAYS kills process even in EPERM trap mode
        self.assertEqual(eval_seccomp_bpf(x64_eperm, nr=1, arch=AUDIT_ARCH_I386, args=(1, 0, 0)), SECCOMP_RET_KILL_PROCESS)
        self.assertEqual(eval_seccomp_bpf(x64_eperm, nr=64, arch=AUDIT_ARCH_AARCH64, args=(1, 0, 0)), SECCOMP_RET_KILL_PROCESS)
        self.assertEqual(eval_seccomp_bpf(a64_strict, nr=1, arch=AUDIT_ARCH_X86_64, args=(1, 0, 0)), SECCOMP_RET_KILL_PROCESS)

        # Pure compute allows write(stdout=1 / stderr=2), exit_group(231), futex(202), anonymous RW mmap(9),
        # while blocking write(fd=3), file-backed mmap, PROT_EXEC mmap, openat(257), socket(41), connect(42), execve(59), ptrace(101).
        self.assertEqual(eval_seccomp_bpf(x64_strict, nr=1, arch=AUDIT_ARCH_X86_64, args=(1, 0, 4)), SECCOMP_RET_ALLOW)
        self.assertEqual(eval_seccomp_bpf(x64_strict, nr=1, arch=AUDIT_ARCH_X86_64, args=(2, 0, 4)), SECCOMP_RET_ALLOW)
        self.assertEqual(eval_seccomp_bpf(x64_strict, nr=1, arch=AUDIT_ARCH_X86_64, args=(3, 0, 4)), SECCOMP_RET_KILL_PROCESS)
        self.assertEqual(eval_seccomp_bpf(x64_eperm, nr=1, arch=AUDIT_ARCH_X86_64, args=(3, 0, 4)), SECCOMP_RET_ERRNO_EPERM)
        self.assertEqual(eval_seccomp_bpf(x64_strict, nr=231, arch=AUDIT_ARCH_X86_64), SECCOMP_RET_ALLOW)
        self.assertEqual(eval_seccomp_bpf(x64_strict, nr=202, arch=AUDIT_ARCH_X86_64), SECCOMP_RET_ALLOW)
        # mmap(NULL, 4096, PROT_READ|PROT_WRITE=3, MAP_PRIVATE|MAP_ANONYMOUS=0x22, -1, 0)
        self.assertEqual(eval_seccomp_bpf(x64_strict, nr=9, arch=AUDIT_ARCH_X86_64, args=(0, 4096, 0x3, 0x22)), SECCOMP_RET_ALLOW)
        # mmap with PROT_EXEC=0x4 or without MAP_ANONYMOUS=0x20 -> blocked!
        self.assertEqual(eval_seccomp_bpf(x64_strict, nr=9, arch=AUDIT_ARCH_X86_64, args=(0, 4096, 0x5, 0x22)), SECCOMP_RET_KILL_PROCESS)
        self.assertEqual(eval_seccomp_bpf(x64_strict, nr=9, arch=AUDIT_ARCH_X86_64, args=(0, 4096, 0x1, 0x02)), SECCOMP_RET_KILL_PROCESS)

        for disallowed_nr in (2, 257, 41, 42, 59, 101):  # open, openat, socket, connect, execve, ptrace
            self.assertEqual(eval_seccomp_bpf(x64_strict, nr=disallowed_nr, arch=AUDIT_ARCH_X86_64), SECCOMP_RET_KILL_PROCESS)
            self.assertEqual(eval_seccomp_bpf(x64_eperm, nr=disallowed_nr, arch=AUDIT_ARCH_X86_64), SECCOMP_RET_ERRNO_EPERM)

        # 2. Read-only file capability binary (#syscalls(openat, read, pread64, pread)) blocks O_WRONLY / O_RDWR / O_CREAT
        ro_app = self.work / "ro_reader.coax"
        ro_app.write_text(
            "#boundary;\n"
            "ro_open :: (p: [] const u8) -> s32 #foreign #effects(foreign, io, reads) #syscalls(openat);\n"
            "ro_read :: (fd: s32, b: [] u8) -> s64 #foreign #effects(foreign, io, writes) #syscalls(read, pread64, pread);\n"
            "main :: () #effects(all) {\n"
            "  p := [5] u8.['w', '.', 'b', 'i', 'n'];\n"
            "  b: [4] u8;\n"
            "  fd := ro_open(p[..]);\n"
            "  _ = ro_read(fd, b[..]);\n"
            "}\n"
        )
        ro_sb = self.work / "ro_sb"
        r_ro = run_cmd([COMPILER, "check", ro_app, "--emit-sandbox", ro_sb])
        self.assertEqual(r_ro.returncode, 0, r_ro.stderr)
        ro_filters = extract_bpf_filters((ro_sb / "ro_reader.seccomp.h").read_text())
        for arch_key, audit_arch, nr_openat in (
            ("linux-x86_64", AUDIT_ARCH_X86_64, 257),
            ("linux-aarch64", AUDIT_ARCH_AARCH64, 56),
        ):
            f_eperm = ro_filters[arch_key]["coax_seccomp_filter_eperm_"]
            # O_RDONLY (0) | O_CLOEXEC (0x80000) -> ALLOW
            self.assertEqual(eval_seccomp_bpf(f_eperm, nr=nr_openat, arch=audit_arch, args=(-100, 0x1000, 0x80000)), SECCOMP_RET_ALLOW)
            # O_WRONLY (1), O_RDWR (2), O_CREAT (0x40), O_TRUNC (0x200), O_APPEND (0x400) -> EPERM (blocks /proc/self/mem write!)
            for bad_flag in (0x1, 0x2, 0x40, 0x200, 0x400):
                self.assertEqual(
                    eval_seccomp_bpf(f_eperm, nr=nr_openat, arch=audit_arch, args=(-100, 0x1000, bad_flag)),
                    SECCOMP_RET_ERRNO_EPERM,
                    f"{arch_key} flag=0x{bad_flag:x}",
                )

    def test_live_os_kernel_confinement_lock_syscalls_and_multithreaded_worker_pool(self):
        # 1. Pure compute Coax binary compiled & executed via `--lock-syscalls`
        pure_locked = self.work / "pure_locked.coax"
        pure_locked.write_text(
            "fib :: (n: int) -> int {\n"
            "  a := 0; b := 1;\n"
            "  for i: 0..<n { next := a + b; a = b; b = next; }\n"
            "  return a;\n"
            "}\n"
            'main :: () { print("fib10=%\\n", fib(10)); }\n'
        )
        r_run = run_cmd([COMPILER, "run", pure_locked, "--lock-syscalls"])
        self.assertEqual(r_run.returncode, 0, r_run.stderr)
        self.assertEqual(r_run.stdout, "fib10=55\n")

        # 2. Emit sandbox for a two-phase sidecar boundary (read-only MODEL_DIR, zero execve/connect/FS_WRITE)
        sidecar_coax = self.work / "sidecar_boundary.coax"
        sidecar_coax.write_text(
            "#boundary;\n"
            "sc_open_ro :: (p: [] const u8) -> s32 #foreign #effects(foreign, io, reads) #syscalls(openat);\n"
            "sc_read :: (fd: s32, out: [] u8) -> s64 #foreign #effects(foreign, io, writes) #syscalls(read, pread64, pread);\n"
            "sc_entry :: (p: [] const u8, out: [] u8) -> s64 #export_c #effects(all) {\n"
            "  fd := sc_open_ro(p);\n"
            "  if fd < 0 { return -1; }\n"
            "  return sc_read(fd, out);\n"
            "}\n"
        )
        sb_dir = self.work / "sidecar_sb"
        c_file = self.work / "sidecar_boundary.c"
        h_file = self.work / "sidecar_boundary.h"
        r_emit = run_cmd(
            [
                COMPILER,
                "c",
                sidecar_coax,
                "--library",
                "--header",
                h_file,
                "-o",
                c_file,
                "--emit-sandbox",
                sb_dir,
            ]
        )
        self.assertEqual(r_emit.returncode, 0, r_emit.stderr)

        model_dir = self.work / "models"
        secret_dir = self.work / "secrets"
        cache_dir = self.work / "cache"
        model_dir.mkdir()
        secret_dir.mkdir()
        cache_dir.mkdir()
        model_file = model_dir / "weights.bin"
        secret_file = secret_dir / "id_ed25519"
        model_file.write_bytes(b"PSIONIC_WEIGHTS_OK")
        secret_file.write_bytes(b"PRIVATE_KEY_NEVER_READ")

        harness_c = self.work / "confinement_harness.c"
        harness_c.write_text(
            '#include <arpa/inet.h>\n'
            '#include <errno.h>\n'
            '#include <fcntl.h>\n'
            '#include <netinet/in.h>\n'
            '#include <pthread.h>\n'
            '#include <stdio.h>\n'
            '#include <stdlib.h>\n'
            '#include <string.h>\n'
            '#include <sys/socket.h>\n'
            '#include <unistd.h>\n'
            '#include "sidecar_sb/sidecar_boundary.seccomp.h"\n\n'
            "typedef struct {\n"
            "  const char *secret_path;\n"
            "  int open_secret_rc;\n"
            "  int open_secret_errno;\n"
            "  int exec_rc;\n"
            "  int exec_errno;\n"
            "  int net_rc;\n"
            "  int net_errno;\n"
            "} worker_result_t;\n\n"
            "static pthread_barrier_like_t_unused;\n"
            "static volatile int g_ready = 0;\n"
            "static volatile int g_go = 0;\n\n"
            "static void *worker_fn(void *arg) {\n"
            "  worker_result_t *res = (worker_result_t *)arg;\n"
            "  __atomic_add_fetch(&g_ready, 1, __ATOMIC_SEQ_CST);\n"
            "  while (!__atomic_load_n(&g_go, __ATOMIC_SEQ_CST)) { usleep(1000); }\n"
            "  errno = 0;\n"
            "  res->open_secret_rc = open(res->secret_path, O_RDONLY);\n"
            "  res->open_secret_errno = errno;\n"
            "  if (res->open_secret_rc >= 0) close(res->open_secret_rc);\n\n"
            "  char *sh_argv[] = { \"/bin/sh\", \"-c\", \"true\", NULL };\n"
            "  errno = 0;\n"
            "  res->exec_rc = execve(\"/bin/sh\", sh_argv, NULL);\n"
            "  res->exec_errno = errno;\n\n"
            "  errno = 0;\n"
            "  int s = socket(AF_INET, SOCK_STREAM, 0);\n"
            "  if (s < 0) {\n"
            "    res->net_rc = -1;\n"
            "    res->net_errno = errno;\n"
            "  } else {\n"
            "    struct sockaddr_in sin;\n"
            "    memset(&sin, 0, sizeof sin);\n"
            "    sin.sin_family = AF_INET;\n"
            "    sin.sin_port = htons(9);\n"
            "    inet_pton(AF_INET, \"93.184.216.34\", &sin.sin_addr);\n"
            "    errno = 0;\n"
            "    res->net_rc = connect(s, (struct sockaddr *)&sin, sizeof sin);\n"
            "    res->net_errno = errno;\n"
            "    close(s);\n"
            "  }\n"
            "  return NULL;\n"
            "}\n\n"
            "int main(int argc, char **argv) {\n"
            "  if (argc != 5) return 2;\n"
            "  const char *mode = argv[1];\n"
            "  const char *model_dir = argv[2];\n"
            "  const char *model_file = argv[3];\n"
            "  const char *secret_file = argv[4];\n\n"
            "  /* Reject RW cache dir when COAX_SANDBOX_ALLOW_FS_WRITE == 0 */\n"
            "  if (strcmp(mode, \"self\") == 0) {\n"
            "    if (coax_sandbox_enter_params(model_dir, model_dir, COAX_SANDBOX_MODE_TRAP_EPERM) == 0) {\n"
            "      fprintf(stderr, \"expected RW cache dir to fail when FS_WRITE is unreachable\\n\");\n"
            "      return 3;\n"
            "    }\n"
            "  }\n\n"
            "  pthread_t th[2];\n"
            "  worker_result_t wres[2];\n"
            "  memset(wres, 0, sizeof wres);\n"
            "  wres[0].secret_path = secret_file;\n"
            "  wres[1].secret_path = \"/etc/passwd\";\n"
            "  for (int i = 0; i < 2; i++) {\n"
            "    if (pthread_create(&th[i], NULL, worker_fn, &wres[i]) != 0) return 4;\n"
            "  }\n"
            "  while (__atomic_load_n(&g_ready, __ATOMIC_SEQ_CST) < 2) { usleep(1000); }\n\n"
            "  if (strcmp(mode, \"self\") == 0) {\n"
            "    if (coax_sandbox_enter_params(model_dir, NULL, COAX_SANDBOX_MODE_TRAP_EPERM) != 0) {\n"
            "      perror(\"coax_sandbox_enter_params\");\n"
            "      return 5;\n"
            "    }\n"
            "  }\n"
            "  __atomic_store_n(&g_go, 1, __ATOMIC_SEQ_CST);\n"
            "  for (int i = 0; i < 2; i++) pthread_join(th[i], NULL);\n\n"
            "  int mfd = open(model_file, O_RDONLY);\n"
            "  char buf[32];\n"
            "  memset(buf, 0, sizeof buf);\n"
            "  ssize_t n = mfd >= 0 ? read(mfd, buf, 18) : -1;\n"
            "  if (mfd >= 0) close(mfd);\n"
            "  int wr_fd = open(model_file, O_WRONLY);\n\n"
            "  printf(\"mech=%s sha_len=%zu model_n=%zd model_ok=%d wr_fd=%d w0=(%d,%d,%d) w1=(%d,%d,%d)\\n\",\n"
            "         coax_sandbox_mechanism(), strlen(coax_sandbox_trust_sha256()), n,\n"
            "         (n == 18 && memcmp(buf, \"PSIONIC_WEIGHTS_OK\", 18) == 0) ? 1 : 0,\n"
            "         wr_fd,\n"
            "         wres[0].open_secret_rc, wres[0].exec_rc, wres[0].net_rc,\n"
            "         wres[1].open_secret_rc, wres[1].exec_rc, wres[1].net_rc);\n"
            "  return 0;\n"
            "}\n".replace("static pthread_barrier_like_t_unused;\n", "")
        )
        harness_bin = self.work / "confinement_harness"
        comp = run_cmd(
            [CC, "-std=c11", "-O1", "-Wall", "-Wextra", "-pthread", f"-I{self.work}", harness_c, "-o", harness_bin]
        )
        self.assertEqual(comp.returncode, 0, comp.stderr)

        if sys.platform in ("darwin", "linux"):
            r_self = run_cmd([harness_bin, "self", model_dir, model_file, secret_file])
            self.assertEqual(r_self.returncode, 0, r_self.stderr)
            self.assertIn("sha_len=64 model_n=18 model_ok=1 wr_fd=-1 w0=(-1,-1,-1) w1=(-1,-1,-1)", r_self.stdout)

        if sys.platform == "darwin" and shutil.which("sandbox-exec"):
            sb_file = sb_dir / "sidecar_boundary.sb"
            r_sbexec = run_cmd(
                [
                    "sandbox-exec",
                    "-D",
                    f"EXEC_PATH={harness_bin}",
                    "-D",
                    f"MODEL_DIR={model_dir}",
                    "-f",
                    sb_file,
                    harness_bin,
                    "prelocked",
                    model_dir,
                    model_file,
                    secret_file,
                ]
            )
            self.assertEqual(r_sbexec.returncode, 0, r_sbexec.stderr)
            self.assertIn("model_n=18 model_ok=1 wr_fd=-1 w0=(-1,-1,-1) w1=(-1,-1,-1)", r_sbexec.stdout)

    def test_r5_landlock_bitmasks_fstat_masking_and_runtime_ro_seccomp_fallback(self):
        # 1. Server binary with optional SY_CAT_FS_WRITE cache syscalls + SY_CAT_NET socket syscalls
        srv_coax = self.work / "srv_optional_cache.coax"
        srv_coax.write_text(
            "#boundary;\n"
            "srv_ro :: (p: [] const u8) -> s32 #foreign #effects(foreign, io, reads) #syscalls(open, openat, read, pread64);\n"
            "srv_rw :: (fd: s32) -> s32 #foreign #effects(foreign, io, writes) #syscalls(pwrite64, mkdirat, unlinkat, renameat2, ftruncate);\n"
            "srv_net :: (fd: s32) -> s32 #foreign #effects(foreign, io, reads, writes) #syscalls(accept4, recvfrom, sendto, write, writev);\n"
            "main :: () #effects(all) {\n"
            "  p := [5] u8.['w', '.', 'b', 'i', 'n'];\n"
            "  fd := srv_ro(p[..]);\n"
            "  _ = srv_rw(fd);\n"
            "  _ = srv_net(fd);\n"
            "}\n"
        )
        srv_sb = self.work / "srv_opt_sb"
        r_srv = run_cmd([COMPILER, "check", srv_coax, "--emit-sandbox", srv_sb])
        self.assertEqual(r_srv.returncode, 0, r_srv.stderr)

        # 2. Non-network binary with optional SY_CAT_FS_WRITE cache syscalls (allow_net == false)
        cli_coax = self.work / "cli_optional_cache.coax"
        cli_coax.write_text(
            "#boundary;\n"
            "cli_ro :: (p: [] const u8) -> s32 #foreign #effects(foreign, io, reads) #syscalls(open, openat, read, pread64);\n"
            "cli_rw :: (fd: s32) -> s32 #foreign #effects(foreign, io, writes) #syscalls(pwrite64, mkdirat, unlinkat, ftruncate, write, writev);\n"
            "main :: () #effects(all) {\n"
            "  p := [5] u8.['w', '.', 'b', 'i', 'n'];\n"
            "  fd := cli_ro(p[..]);\n"
            "  _ = cli_rw(fd);\n"
            "}\n"
        )
        cli_sb = self.work / "cli_opt_sb"
        r_cli = run_cmd([COMPILER, "check", cli_coax, "--emit-sandbox", cli_sb])
        self.assertEqual(r_cli.returncode, 0, r_cli.stderr)

        srv_seccomp_h = srv_sb / "srv_optional_cache.seccomp.h"
        srv_filters = extract_bpf_filters(srv_seccomp_h.read_text())
        cli_filters = extract_bpf_filters((cli_sb / "cli_optional_cache.seccomp.h").read_text())

        # Verify BPF VM behavior on both linux-x86_64 and linux-aarch64
        arch_specs = (
            ("linux-x86_64", AUDIT_ARCH_X86_64, 2, 257, 1, 20, 18, 258, 263, 316, 77),
            ("linux-aarch64", AUDIT_ARCH_AARCH64, -1, 56, 64, 66, 68, 34, 35, 276, 46),
        )
        for arch_key, audit_arch, nr_open, nr_openat, nr_write, nr_writev, nr_pwrite64, nr_mkdirat, nr_unlinkat, nr_renameat2, nr_ftruncate in arch_specs:
            f_rw_eperm = srv_filters[arch_key]["coax_seccomp_filter_eperm_"]
            f_ro_eperm = srv_filters[arch_key]["coax_seccomp_filter_eperm_ro_"]
            f_ro_strict = srv_filters[arch_key]["coax_seccomp_filter_strict_ro_"]

            # RW filter allows O_RDWR on openat (confined to KERNEL_CACHE_DIR by Landlock) and mkdirat/pwrite64
            self.assertEqual(eval_seccomp_bpf(f_rw_eperm, nr=nr_openat, arch=audit_arch, args=(-100, 0x1000, 0x2)), SECCOMP_RET_ALLOW)
            self.assertEqual(eval_seccomp_bpf(f_rw_eperm, nr=nr_mkdirat, arch=audit_arch), SECCOMP_RET_ALLOW)
            self.assertEqual(eval_seccomp_bpf(f_rw_eperm, nr=nr_pwrite64, arch=audit_arch), SECCOMP_RET_ALLOW)

            # Companion _ro_ filter (selected when rw_count == 0) allows O_RDONLY | O_CLOEXEC,
            # but rejects O_WRONLY (0x1), O_RDWR (0x2, e.g. /proc/self/mem), O_CREAT (0x40), O_TRUNC (0x200), O_APPEND (0x400)!
            self.assertEqual(eval_seccomp_bpf(f_ro_eperm, nr=nr_openat, arch=audit_arch, args=(-100, 0x1000, 0x80000)), SECCOMP_RET_ALLOW)
            self.assertEqual(eval_seccomp_bpf(f_ro_strict, nr=nr_openat, arch=audit_arch, args=(-100, 0x1000, 0x80000)), SECCOMP_RET_ALLOW)
            for bad_flag in (0x1, 0x2, 0x40, 0x200, 0x400):
                self.assertEqual(
                    eval_seccomp_bpf(f_ro_eperm, nr=nr_openat, arch=audit_arch, args=(-100, 0x1000, bad_flag)),
                    SECCOMP_RET_ERRNO_EPERM,
                    f"{arch_key} openat flag=0x{bad_flag:x}",
                )
                self.assertEqual(
                    eval_seccomp_bpf(f_ro_strict, nr=nr_openat, arch=audit_arch, args=(-100, 0x1000, bad_flag)),
                    SECCOMP_RET_KILL_PROCESS,
                    f"{arch_key} strict openat flag=0x{bad_flag:x}",
                )
                if nr_open >= 0:
                    self.assertEqual(
                        eval_seccomp_bpf(f_ro_eperm, nr=nr_open, arch=audit_arch, args=(0x1000, bad_flag)),
                        SECCOMP_RET_ERRNO_EPERM,
                        f"{arch_key} open flag=0x{bad_flag:x}",
                    )
                    self.assertEqual(
                        eval_seccomp_bpf(f_ro_strict, nr=nr_open, arch=audit_arch, args=(0x1000, bad_flag)),
                        SECCOMP_RET_KILL_PROCESS,
                        f"{arch_key} strict open flag=0x{bad_flag:x}",
                    )

            # _ro_ filter blocks SY_CAT_FS_WRITE-only syscalls (pwrite64, mkdirat, unlinkat, renameat2, ftruncate)
            for fs_wr_nr in (nr_pwrite64, nr_mkdirat, nr_unlinkat, nr_renameat2, nr_ftruncate):
                self.assertEqual(eval_seccomp_bpf(f_ro_eperm, nr=fs_wr_nr, arch=audit_arch), SECCOMP_RET_ERRNO_EPERM)
                self.assertEqual(eval_seccomp_bpf(f_ro_strict, nr=fs_wr_nr, arch=audit_arch), SECCOMP_RET_KILL_PROCESS)

            # Server binary (allow_net == true) keeps write / writev on accepted socket FDs (e.g. fd=9)
            self.assertEqual(eval_seccomp_bpf(f_ro_eperm, nr=nr_write, arch=audit_arch, args=(9, 0x2000, 64)), SECCOMP_RET_ALLOW)
            self.assertEqual(eval_seccomp_bpf(f_ro_eperm, nr=nr_writev, arch=audit_arch, args=(9, 0x2000, 2)), SECCOMP_RET_ALLOW)

            # Non-network binary (allow_net == false) restricts write / writev to stdout(1)/stderr(2) in _ro_ mode
            cli_ro_eperm = cli_filters[arch_key]["coax_seccomp_filter_eperm_ro_"]
            self.assertEqual(eval_seccomp_bpf(cli_ro_eperm, nr=nr_write, arch=audit_arch, args=(1, 0x2000, 8)), SECCOMP_RET_ALLOW)
            self.assertEqual(eval_seccomp_bpf(cli_ro_eperm, nr=nr_write, arch=audit_arch, args=(2, 0x2000, 8)), SECCOMP_RET_ALLOW)
            self.assertEqual(eval_seccomp_bpf(cli_ro_eperm, nr=nr_write, arch=audit_arch, args=(9, 0x2000, 8)), SECCOMP_RET_ERRNO_EPERM)
            self.assertEqual(eval_seccomp_bpf(cli_ro_eperm, nr=nr_writev, arch=audit_arch, args=(9, 0x2000, 2)), SECCOMP_RET_ERRNO_EPERM)

        # 3. Compile & execute the generated Linux Landlock + seccomp C11 code path against real directory & regular-file FDs
        ll_probe_c = self.work / "linux_landlock_seccomp_probe.c"
        ll_probe_c.write_text(
            "#include <errno.h>\n"
            "#include <fcntl.h>\n"
            "#include <stdarg.h>\n"
            "#include <stdint.h>\n"
            "#include <stdio.h>\n"
            "#include <stdlib.h>\n"
            "#include <string.h>\n"
            "#include <sys/stat.h>\n"
            "#include <unistd.h>\n\n"
            "typedef struct recorded_rule { int fd; uint64_t access; mode_t st_mode; } recorded_rule_t;\n"
            "static recorded_rule_t g_rules[32];\n"
            "static size_t g_num_rules = 0;\n"
            "static const void *g_last_seccomp_filter = NULL;\n"
            "static unsigned short g_last_seccomp_len = 0;\n"
            "static long g_mock_abi = 3;\n\n"
            "static int mock_prctl(int option, ...) { (void)option; return 0; }\n"
            "static long mock_syscall(long nr, ...) {\n"
            "  va_list ap;\n"
            "  va_start(ap, nr);\n"
            "  if (nr == 444) { /* landlock_create_ruleset */\n"
            "    const void *attr = va_arg(ap, const void *);\n"
            "    size_t sz = va_arg(ap, size_t);\n"
            "    uint32_t flags = va_arg(ap, uint32_t);\n"
            "    va_end(ap);\n"
            "    if (attr == NULL && sz == 0 && flags == 1u) return g_mock_abi;\n"
            "    if (sz != sizeof(uint64_t)) { errno = EINVAL; return -1; }\n"
            "    return dup(0); /* valid closeable ruleset fd */\n"
            "  }\n"
            "  if (nr == 445) { /* landlock_add_rule */\n"
            "    int rfd = va_arg(ap, int); (void)rfd;\n"
            "    int rule_type = va_arg(ap, int);\n"
            "    const uint8_t *pb = va_arg(ap, const uint8_t *);\n"
            "    va_end(ap);\n"
            "    if (rule_type != 1 || !pb) { errno = EINVAL; return -1; }\n"
            "    uint64_t allowed = 0;\n"
            "    int32_t pfd = -1;\n"
            "    memcpy(&allowed, pb, sizeof(uint64_t));\n"
            "    memcpy(&pfd, pb + sizeof(uint64_t), sizeof(int32_t));\n"
            "    struct stat st;\n"
            "    if (fstat(pfd, &st) != 0) { errno = EBADF; return -1; }\n"
            "    /* Kernel Landlock ABI rule: non-directory FDs reject any bit outside EXECUTE(0)|WRITE_FILE(1)|READ_FILE(2)|TRUNCATE(14) with EINVAL! */\n"
            "    const uint64_t k_file_allowed = (1ULL << 0) | (1ULL << 1) | (1ULL << 2) | (1ULL << 14);\n"
            "    if (!S_ISDIR(st.st_mode) && (allowed & ~k_file_allowed) != 0) { errno = EINVAL; return -1; }\n"
            "    if (g_num_rules < 32) {\n"
            "      g_rules[g_num_rules].fd = pfd;\n"
            "      g_rules[g_num_rules].access = allowed;\n"
            "      g_rules[g_num_rules].st_mode = st.st_mode;\n"
            "      g_num_rules++;\n"
            "    }\n"
            "    return 0;\n"
            "  }\n"
            "  if (nr == 446) { va_end(ap); return 0; } /* landlock_restrict_self */\n"
            "  if (nr == 317) { /* seccomp(x86_64) */\n"
            "    unsigned int op = va_arg(ap, unsigned int); (void)op;\n"
            "    unsigned int fl = va_arg(ap, unsigned int); (void)fl;\n"
            "    const struct { unsigned short len; const void *filter; } *prog = va_arg(ap, const void *);\n"
            "    va_end(ap);\n"
            "    g_last_seccomp_len = prog->len;\n"
            "    g_last_seccomp_filter = prog->filter;\n"
            "    return 0;\n"
            "  }\n"
            "  va_end(ap);\n"
            "  errno = ENOSYS;\n"
            "  return -1;\n"
            "}\n\n"
            "#undef __APPLE__\n"
            "#ifndef __linux__\n#define __linux__ 1\n#endif\n"
            "#undef __aarch64__\n"
            "#ifndef __x86_64__\n#define __x86_64__ 1\n#endif\n"
            "#undef O_PATH\n"
            "#define O_PATH 0\n"
            "#define COAX_SYSCALL_FN mock_syscall\n"
            "#define COAX_PRCTL_FN mock_prctl\n"
            f'#include "{srv_seccomp_h.as_posix()}"\n\n'
            "/* Compile-time exact <linux/landlock.h> bit assertions (R5-1) */\n"
            "_Static_assert(COAX_LANDLOCK_ACCESS_FS_EXECUTE == (1ULL << 0), \"EXECUTE bit 0\");\n"
            "_Static_assert(COAX_LANDLOCK_ACCESS_FS_WRITE_FILE == (1ULL << 1), \"WRITE_FILE bit 1\");\n"
            "_Static_assert(COAX_LANDLOCK_ACCESS_FS_READ_FILE == (1ULL << 2), \"READ_FILE bit 2\");\n"
            "_Static_assert(COAX_LANDLOCK_ACCESS_FS_READ_DIR == (1ULL << 3), \"READ_DIR bit 3\");\n"
            "_Static_assert(COAX_LANDLOCK_ACCESS_FS_MAKE_CHAR == (1ULL << 6), \"MAKE_CHAR bit 6\");\n"
            "_Static_assert(COAX_LANDLOCK_ACCESS_FS_MAKE_DIR == (1ULL << 7), \"MAKE_DIR bit 7\");\n"
            "_Static_assert((COAX_LANDLOCK_ACCESS_FS_READ_ONLY & (1ULL << 1)) == 0ULL, \"RO must NEVER grant WRITE_FILE\");\n"
            "_Static_assert(COAX_LANDLOCK_ACCESS_FS_READ_ONLY == ((1ULL << 2) | (1ULL << 3)), \"RO == READ_FILE | READ_DIR\");\n"
            "_Static_assert(COAX_LANDLOCK_ACCESS_FS_EXEC_READ == ((1ULL << 0) | (1ULL << 2) | (1ULL << 3)), \"EXEC_READ\");\n"
            "_Static_assert((COAX_LANDLOCK_ACCESS_FS_READ_WRITE & (1ULL << 7)) != 0ULL, \"RW must grant MAKE_DIR\");\n"
            "_Static_assert((COAX_LANDLOCK_ACCESS_FS_READ_WRITE & (1ULL << 6)) == 0ULL, \"RW must NOT grant MAKE_CHAR\");\n\n"
            "int main(int argc, char **argv) {\n"
            "  if (argc != 5) return 2;\n"
            "  const char *ro_dir = argv[1];\n"
            "  const char *ro_file = argv[2];\n"
            "  const char *rw_dir = argv[3];\n"
            "  const char *rw_file = argv[4];\n\n"
            "  /* A. Direct coax_landlock_confine_fds on mixed directory + regular-file FDs (e.g. /proc/self/statm) */\n"
            "  int fd_ro_dir = open(ro_dir, O_RDONLY);\n"
            "  int fd_ro_file = open(ro_file, O_RDONLY);\n"
            "  int fd_rw_dir = open(rw_dir, O_RDONLY);\n"
            "  int fd_rw_file = open(rw_file, O_RDONLY);\n"
            "  if (fd_ro_dir < 0 || fd_ro_file < 0 || fd_rw_dir < 0 || fd_rw_file < 0) return 3;\n"
            "  int ro_fds[2] = { fd_ro_dir, fd_ro_file };\n"
            "  int rw_fds[2] = { fd_rw_dir, fd_rw_file };\n"
            "  g_num_rules = 0;\n"
            "  if (coax_landlock_confine_fds(ro_fds, 2, rw_fds, 2) != 0) { perror(\"confine_fds\"); return 4; }\n"
            "  if (g_num_rules != 4) return 5;\n"
            "  if (g_rules[0].access != ((1ULL << 2) | (1ULL << 3))) return 6; /* dir RO = READ_FILE | READ_DIR */\n"
            "  if (g_rules[1].access != (1ULL << 2)) return 7;                 /* file RO = READ_FILE only */\n"
            "  if (g_rules[2].access != (COAX_LANDLOCK_ACCESS_FS_READ_WRITE & COAX_LANDLOCK_ABI_V3_MASK)) return 8;\n"
            "  if (g_rules[3].access != ((1ULL << 1) | (1ULL << 2) | (1ULL << 14))) return 9; /* file RW = WRITE_FILE | READ_FILE | TRUNCATE */\n"
            "  close(fd_ro_dir); close(fd_ro_file); close(fd_rw_dir); close(fd_rw_file);\n\n"
            "  /* B. coax_landlock_confine_paths grants EXEC_READ to /usr and READ_ONLY (no EXECUTE, no WRITE_FILE) to MODEL_DIR */\n"
            "  g_num_rules = 0;\n"
            "  const char *paths_ro[3] = { \"/usr\", ro_dir, ro_file };\n"
            "  if (coax_landlock_confine_paths(paths_ro, 3, NULL, 0) != 0) { perror(\"confine_paths\"); return 10; }\n"
            "  if (g_num_rules != 3) return 11;\n"
            "  if (g_rules[0].access != ((1ULL << 0) | (1ULL << 2) | (1ULL << 3))) return 12; /* /usr EXEC_READ */\n"
            "  if (g_rules[1].access != ((1ULL << 2) | (1ULL << 3))) return 13;                /* MODEL_DIR READ_ONLY */\n"
            "  if (g_rules[2].access != (1ULL << 2)) return 14;                                /* statm FILE_RO */\n\n"
            "  /* C. coax_sandbox_enter_with_config selects _ro_ filter when rw_count == 0, and RW filter when rw_count > 0 (R5-2) */\n"
            "  g_last_seccomp_filter = NULL;\n"
            "  coax_sandbox_config cfg_ro = { COAX_SANDBOX_MODE_TRAP_EPERM, ro_dir, NULL, NULL, 0, NULL, 0 };\n"
            "  if (coax_sandbox_enter_with_config(&cfg_ro) != 0) return 15;\n"
            "  if (g_last_seccomp_filter != (const void *)coax_seccomp_filter_eperm_ro_) return 16;\n\n"
            "  g_last_seccomp_filter = NULL;\n"
            "  coax_sandbox_config cfg_strict_ro = { COAX_SANDBOX_MODE_STRICT, ro_dir, \"\", NULL, 0, NULL, 0 };\n"
            "  if (coax_sandbox_enter_with_config(&cfg_strict_ro) != 0) return 17;\n"
            "  if (g_last_seccomp_filter != (const void *)coax_seccomp_filter_strict_ro_) return 18;\n\n"
            "  g_last_seccomp_filter = NULL;\n"
            "  coax_sandbox_config cfg_rw = { COAX_SANDBOX_MODE_TRAP_EPERM, ro_dir, rw_dir, NULL, 0, NULL, 0 };\n"
            "  if (coax_sandbox_enter_with_config(&cfg_rw) != 0) return 19;\n"
            "  if (g_last_seccomp_filter != (const void *)coax_seccomp_filter_eperm_) return 20;\n\n"
            "  printf(\"r5_linux_probe_ok\\n\");\n"
            "  return 0;\n"
            "}\n"
        )
        ll_probe_bin = self.work / "linux_landlock_seccomp_probe"
        comp_ll = run_cmd([CC, "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror", ll_probe_c, "-o", ll_probe_bin])
        self.assertEqual(comp_ll.returncode, 0, comp_ll.stderr)

        ro_dir = self.work / "r5_ro_dir"
        rw_dir = self.work / "r5_rw_dir"
        ro_dir.mkdir()
        rw_dir.mkdir()
        ro_file = self.work / "r5_statm_file"
        rw_file = self.work / "r5_cache_file"
        ro_file.write_bytes(b"1024 512 0 0 0 0 0\n")
        rw_file.write_bytes(b"PSKCACH1")

        r_ll = run_cmd([ll_probe_bin, ro_dir, ro_file, rw_dir, rw_file])
        self.assertEqual(r_ll.returncode, 0, f"rc={r_ll.returncode} stderr={r_ll.stderr}")
        self.assertEqual(r_ll.stdout.strip(), "r5_linux_probe_ok")


if __name__ == "__main__":
    unittest.main()
