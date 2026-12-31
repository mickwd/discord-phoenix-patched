"""Tests for linux/discord_phoenix_patcher.py.

    python3 -m unittest discover -s linux -p "test_*.py"
    PHOENIX_LINUX_BINARY=/path/to/bin/discord-phoenix python3 -m unittest discover -s linux -p "test_*.py"
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "discord_phoenix_patcher.py")

_spec = importlib.util.spec_from_file_location("discord_phoenix_patcher", SCRIPT)
dpp = importlib.util.module_from_spec(_spec)
sys.modules["discord_phoenix_patcher"] = dpp
_spec.loader.exec_module(dpp)

KEY = dpp.EXPERIMENT_KEY


def make_elf(segments, e_type=3, e_machine=62, ei_class=2, ei_data=1):
    """Tiny ELF64 with the given (offset, vaddr, data, flags) PT_LOAD segments."""
    size = max(off + len(data) for off, _va, data, _flags in segments) + 0x100
    buf = bytearray(size)
    buf[0:7] = b"\x7fELF" + bytes((ei_class, ei_data, 1))
    struct.pack_into(
        "<HHIQQQIHHHHHH", buf, 16,
        e_type, e_machine, 1, 0, 0x40, 0, 0,
        64, 56, len(segments), 64, 0, 0,
    )
    for i, (off, va, data, flags) in enumerate(segments):
        struct.pack_into(
            "<IIQQQQQQ", buf, 0x40 + i * 56,
            1, flags, off, va, va, len(data), len(data), 0x1000,
        )
        buf[off:off + len(data)] = data
    return bytes(buf)


def gate_bytes(reg=3, lea_modrm=0x15, rel=0x10):
    """test al,al; je +rel; mov byte [reg],2; mov qword [reg+8],0; jmp rel32 (then rel bytes of filler)."""
    return (b"\x84\xc0\x74" + bytes((rel,)) + b"\xc6" + bytes((reg,)) + b"\x02"
            + b"\x48\xc7" + bytes((0x40 | reg,)) + b"\x08\x00\x00\x00\x00\xe9\x00\x00\x00\x00")


def nop_gate_bytes(reg=3):
    return b"\x84\xc0\x90\x90" + gate_bytes(reg)[4:]


TEXT_OFF = 0x1000
TEXT_VA = 0x400000
RO_OFF = 0x2000
RO_VA = 0x500000
KEY_OFF = RO_OFF + 0x100
KEY_VA = RO_VA + 0x100
GATE_P = TEXT_OFF + 0x40
GATE_VA = TEXT_VA + 0x40
LEA_OFF = GATE_P + 20           # rel = 0x10
LEA_VA = TEXT_VA + (LEA_OFF - TEXT_OFF)


def build_image(patched=False, reg=3, lea_byte=0x15, gate_p=GATE_P, lea_at=None,
                key=True, second_gate=None, lea_exec=True):
    """ELF with one gate (or more) whose je lands on a `lea reg,[rip+disp32]` -> key."""
    text = bytearray(0x300)
    lea_off = gate_p + 20 if lea_at is None else lea_at
    lea_va = TEXT_VA + (lea_off - TEXT_OFF)
    blob = nop_gate_bytes(reg) if patched else gate_bytes(reg)
    if second_gate is not None:
        # A second, independent gate + lea pair further along in .text.
        p2 = second_gate["p"]
        lea2 = p2 + 20
        blob2 = nop_gate_bytes(reg) if second_gate["patched"] else gate_bytes(reg)
        text[p2 - TEXT_OFF:p2 - TEXT_OFF + len(blob2)] = blob2
        lea2_va = TEXT_VA + (lea2 - TEXT_OFF)
        disp2 = KEY_VA - (lea2_va + 7)
        text[lea2 - TEXT_OFF:lea2 - TEXT_OFF + 7] = b"\x48\x8d" + bytes((lea_byte,)) + struct.pack("<i", disp2)
    text[gate_p - TEXT_OFF:gate_p - TEXT_OFF + len(blob)] = blob
    disp = KEY_VA - (lea_va + 7)
    text[lea_off - TEXT_OFF:lea_off - TEXT_OFF + 7] = b"\x48\x8d" + bytes((lea_byte,)) + struct.pack("<i", disp)
    ro = bytearray(0x200)
    if key:
        ro[0x100:0x100 + len(KEY)] = KEY
    text_flags = 5 if lea_exec else 4
    return make_elf([
        (TEXT_OFF, TEXT_VA, bytes(text), text_flags),
        (RO_OFF, RO_VA, bytes(ro), 4),
    ])


def run_cli(args, xdg, stdin_text=""):
    env = dict(os.environ)
    env["XDG_CONFIG_HOME"] = xdg
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, SCRIPT] + list(args),
        input=stdin_text.encode("utf-8"),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=env, timeout=120,
    )


def out(res):
    return (res.stdout + res.stderr).decode("utf-8", "replace")


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class ScanTests(unittest.TestCase):
    def test_original_linux_shape(self):
        data = build_image()
        s = dpp.scan_gate(data)
        self.assertIsNone(s.error)
        self.assertFalse(s.patched)
        self.assertEqual(s.check_offset, GATE_P)
        self.assertEqual(s.je_offset, GATE_P + 2)
        self.assertEqual(s.rel_byte, 0x10)
        self.assertEqual(s.check_va, GATE_VA)
        self.assertEqual(s.lea_offset, LEA_OFF)
        self.assertEqual(s.lea_va, LEA_VA)

    def test_patched_is_detected_with_recomputed_rel(self):
        s = dpp.scan_gate(build_image(patched=True))
        self.assertIsNone(s.error)
        self.assertTrue(s.patched)
        self.assertEqual(s.check_offset, GATE_P)
        self.assertEqual(s.rel_byte, 0x10)

    def test_windows_shape_rsi_r8_still_matches(self):
        # test al,al; je; mov byte [rsi],2; mov qword [rsi+8],0; jmp; lea r8,[rip+..]
        data = build_image(reg=6, lea_byte=0x05)
        for patched in (False, True):
            s = dpp.scan_gate(build_image(patched=patched, reg=6, lea_byte=0x05))
            self.assertIsNone(s.error)
            self.assertEqual(s.patched, patched)
            self.assertEqual(s.check_offset, GATE_P)
            self.assertEqual(s.rel_byte, 0x10)

    def test_other_len_register_renamed(self):
        # c6 02 02 / 48 c7 42 08 .. (rdx) and lea rcx,[rip+..] (0x0d)
        s = dpp.scan_gate(build_image(reg=2, lea_byte=0x0d))
        self.assertIsNone(s.error)
        self.assertEqual(s.check_offset, GATE_P)

    def test_not_elf(self):
        s = dpp.scan_gate(b"MZ" + b"\x00" * 200)
        self.assertIsNotNone(s.error)
        self.assertIn("ELF", s.error)

    def test_wrong_arch(self):
        data = bytearray(build_image())
        struct.pack_into("<H", data, 18, 183)  # EM_AARCH64
        self.assertIn("x86-64", dpp.scan_gate(bytes(data)).error)

    def test_32bit_rejected(self):
        data = bytearray(build_image())
        data[4] = 1
        self.assertIn("64-bit", dpp.scan_gate(bytes(data)).error)

    def test_key_missing(self):
        s = dpp.scan_gate(build_image(key=False))
        self.assertIsNotNone(s.error)
        self.assertIn("not found", s.error)

    def test_key_present_but_no_lea(self):
        text = bytearray(0x300)
        text[0x40:0x50] = gate_bytes()
        data = make_elf([(TEXT_OFF, TEXT_VA, bytes(text), 5),
                         (RO_OFF, RO_VA, KEY + b"\x00" * 64, 4)])
        s = dpp.scan_gate(data)
        self.assertIn("no LEA", s.error)

    def test_lea_outside_executable_segment_is_ignored(self):
        s = dpp.scan_gate(build_image(lea_exec=False))
        self.assertIsNotNone(s.error)

    def test_pattern_broken(self):
        data = bytearray(build_image())
        data[GATE_P + 4] = 0xC7  # not a mov byte [rX], imm8
        self.assertIn("Pattern", dpp.scan_gate(bytes(data)).error)

    def test_je_must_land_on_lea(self):
        data = bytearray(build_image())
        data[GATE_P + 3] = 0x11  # je no longer lands exactly on the lea
        self.assertIsNotNone(dpp.scan_gate(bytes(data)).error)

    def test_ambiguous_two_unpatched(self):
        s = dpp.scan_gate(build_image(second_gate={"p": TEXT_OFF + 0x140, "patched": False}))
        self.assertIsNotNone(s.error)
        self.assertIn("Ambiguous", s.error)

    def test_ambiguous_prefers_the_unpatched_one(self):
        s = dpp.scan_gate(build_image(patched=True, second_gate={"p": TEXT_OFF + 0x140, "patched": False}))
        self.assertIsNone(s.error)
        self.assertFalse(s.patched)
        self.assertEqual(s.check_offset, TEXT_OFF + 0x140)

    def test_elf_vaddr_offset_mapping_is_used(self):
        # vaddr != offset here (text at 0x400000 / file 0x1000); a scanner using
        # file offsets as virtual addresses would never resolve the lea target.
        data = build_image()
        self.assertNotEqual(TEXT_OFF, TEXT_VA)
        self.assertIsNone(dpp.scan_gate(data).error)


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="phoenix-test-")
        self.xdg = os.path.join(self.tmp, "xdg")
        self.root = os.path.join(self.xdg, "discord")
        self.app = os.path.join(self.root, "phoenix-2.0.102204")
        self.bin = os.path.join(self.app, "bin")
        self.exe = os.path.join(self.bin, "discord-phoenix")
        self.backup = self.exe + ".orig-gate"
        self.settings = os.path.join(self.root, "launcher_settings.toml")
        os.makedirs(os.path.join(self.app, "lib", "discord-phoenix"))
        os.makedirs(self.bin)
        self.original = build_image()
        with open(self.exe, "wb") as f:
            f.write(self.original)
        os.chmod(self.exe, 0o755)
        with open(os.path.join(self.app, "Discord"), "w", encoding="utf-8", newline="\n") as f:
            f.write('#!/bin/sh\nexec "$(dirname "$0")/bin/discord-phoenix" "$@"\n')
        with open(self.settings, "w", encoding="utf-8", newline="\n") as f:
            f.write('# launcher settings\ndistribution = "app"\nkeep = 1\n\n[other]\ndistribution = "keep"\n')

    def tearDown(self):
        for dirpath, dirnames, filenames in os.walk(self.tmp):
            for name in dirnames + filenames:
                try:
                    os.chmod(os.path.join(dirpath, name), 0o755)
                except OSError:
                    pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_check_changes_nothing(self):
        r = run_cli(["--check"], self.xdg)
        self.assertEqual(r.returncode, 0, out(r))
        self.assertIn("not patched", out(r))
        self.assertIn('distribution = "app"', out(r))
        with open(self.exe, "rb") as f:
            self.assertEqual(f.read(), self.original)
        self.assertFalse(os.path.exists(self.backup))
        with open(self.settings, encoding="utf-8") as f:
            self.assertIn('distribution = "app"', f.read())

    def test_patch_and_revert_roundtrip(self):
        r = run_cli(["--no-open"], self.xdg)
        self.assertEqual(r.returncode, 0, out(r))
        self.assertIn("Patch applied", out(r))
        with open(self.exe, "rb") as f:
            patched = f.read()
        self.assertEqual(patched[GATE_P + 2:GATE_P + 4], b"\x90\x90")
        self.assertEqual(len(patched), len(self.original))
        self.assertEqual(patched[:GATE_P + 2], self.original[:GATE_P + 2])
        self.assertEqual(patched[GATE_P + 4:], self.original[GATE_P + 4:])
        with open(self.backup, "rb") as f:
            self.assertEqual(f.read(), self.original)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(self.exe).st_mode), 0o755)
        with open(self.settings, encoding="utf-8") as f:
            text = f.read()
        self.assertIn('distribution = "phoenix"', text)
        self.assertIn("keep = 1", text)
        self.assertIn('[other]\ndistribution = "keep"', text)

        # Second run: already patched, harmless.
        r = run_cli(["--no-open"], self.xdg)
        self.assertEqual(r.returncode, 0, out(r))
        self.assertIn("already patched", out(r))

        r = run_cli(["--check"], self.xdg)
        self.assertIn("PATCHED (gate disabled)", out(r))
        self.assertIn("Backup SHA256", out(r))

        r = run_cli(["--revert", "--no-open"], self.xdg)
        self.assertEqual(r.returncode, 0, out(r))
        self.assertIn("Revert OK", out(r))
        with open(self.exe, "rb") as f:
            self.assertEqual(f.read(), self.original)
        with open(self.settings, encoding="utf-8") as f:
            self.assertIn('distribution = "app"', f.read())

        r = run_cli(["--check"], self.xdg)
        self.assertIn("not patched", out(r))

    def test_revert_rebuilds_je_without_backup(self):
        r = run_cli(["--no-open"], self.xdg)
        self.assertEqual(r.returncode, 0, out(r))
        os.remove(self.backup)
        r = run_cli(["--revert", "--no-open"], self.xdg)
        self.assertEqual(r.returncode, 0, out(r))
        self.assertIn("je rebuilt", out(r))
        with open(self.exe, "rb") as f:
            self.assertEqual(f.read(), self.original)

    def test_revert_when_not_patched(self):
        r = run_cli(["--revert", "--no-open"], self.xdg)
        self.assertEqual(r.returncode, 0, out(r))
        self.assertIn("Nothing to revert", out(r))
        self.assertEqual(sha(self.exe), hashlib.sha256(self.original).hexdigest())

    def test_no_launcher_leaves_toml_untouched(self):
        with open(self.settings, encoding="utf-8") as f:
            before = f.read()
        r = run_cli(["--no-open", "--no-launcher"], self.xdg)
        self.assertEqual(r.returncode, 0, out(r))
        with open(self.settings, encoding="utf-8") as f:
            self.assertEqual(f.read(), before)

    def test_autodetect_picks_highest_version(self):
        older = os.path.join(self.root, "phoenix-2.0.999")
        older_exe = os.path.join(older, "bin", "discord-phoenix")
        os.makedirs(os.path.dirname(older_exe))
        with open(older_exe, "wb") as f:
            f.write(build_image(second_gate={"p": TEXT_OFF + 0x140, "patched": False}))  # would fail scan if picked
        r = run_cli(["--check"], self.xdg)
        self.assertEqual(r.returncode, 0, out(r))
        self.assertIn("2.0.102204", out(r))
        self.assertNotIn("2.0.999", out(r))

    def test_autodetect_other_channel(self):
        shutil.rmtree(self.root)
        app = os.path.join(self.xdg, "discordptb", "phoenix-2.0.102199")
        os.makedirs(os.path.join(app, "bin"))
        with open(os.path.join(app, "bin", "discord-phoenix"), "wb") as f:
            f.write(self.original)
        r = run_cli(["--check"], self.xdg)
        self.assertEqual(r.returncode, 0, out(r))
        self.assertIn("2.0.102199", out(r))

    def test_hint_forms(self):
        hints = [
            ["--path", self.exe],
            ["--path=" + self.exe],
            ["-p", self.bin],
            ["-p", self.app],
            ["-p", self.root],
            ["-p", self.xdg],
            ["-p", os.path.join(self.app, "Discord")],   # the small shell wrapper
            [self.exe],
        ]
        for hint in hints:
            r = run_cli(["--check"] + hint, self.xdg)
            self.assertEqual(r.returncode, 0, "%s -> %s" % (hint, out(r)))
            self.assertIn("not patched", out(r))

    def test_missing_path_fails(self):
        r = run_cli(["--check", "--path", os.path.join(self.tmp, "nope")], self.xdg)
        self.assertEqual(r.returncode, 1)
        self.assertIn("does not exist", out(r))

    def test_unknown_binary_fails_without_changes(self):
        junk = b"\x7fELF" + b"\x00" * 300
        with open(self.exe, "wb") as f:
            f.write(junk)
        r = run_cli(["--no-open"], self.xdg)
        self.assertEqual(r.returncode, 1)
        with open(self.exe, "rb") as f:
            self.assertEqual(f.read(), junk)
        self.assertFalse(os.path.exists(self.backup))

    def test_appimage_is_rejected_with_explanation(self):
        appimage = os.path.join(self.tmp, "discord_phoenix.appimage")
        with open(appimage, "wb") as f:
            f.write(b"\x7fELF" + b"\x00" * 5 + b"AI\x02" + b"\x00" * 100)
        r = run_cli(["--path", appimage, "--no-open"], self.xdg)
        self.assertEqual(r.returncode, 1)
        self.assertIn("AppImage", out(r))

    def test_unwritable_binary_reports_permission_error(self):
        if os.name != "posix" or (hasattr(os, "geteuid") and os.geteuid() == 0):
            self.skipTest("needs a non-root POSIX user")
        os.chmod(self.exe, 0o555)
        os.chmod(self.bin, 0o555)
        os.chmod(self.app, 0o555)
        try:
            r = run_cli(["--no-open"], self.xdg)
            self.assertEqual(r.returncode, 1)
            self.assertIn("sudo", out(r))
            self.assertFalse(os.path.exists(self.backup))
        finally:
            os.chmod(self.app, 0o755)
            os.chmod(self.bin, 0o755)
            os.chmod(self.exe, 0o755)

    def test_bad_argument(self):
        r = run_cli(["--bogus"], self.xdg)
        self.assertEqual(r.returncode, 1)
        self.assertIn("Unrecognized argument", out(r))


REAL_BINARY = os.environ.get("PHOENIX_LINUX_BINARY")


@unittest.skipUnless(REAL_BINARY and os.path.isfile(REAL_BINARY),
                     "set PHOENIX_LINUX_BINARY to a real Linux bin/discord-phoenix to run this")
class RealBinaryTests(unittest.TestCase):
    def test_real_binary_patch_and_revert_on_a_copy(self):
        tmp = tempfile.mkdtemp(prefix="phoenix-real-")
        try:
            app = os.path.join(tmp, "xdg", "discord", "phoenix-2.0.102204")
            os.makedirs(os.path.join(app, "bin"))
            os.makedirs(os.path.join(app, "lib", "discord-phoenix"))
            exe = os.path.join(app, "bin", "discord-phoenix")
            shutil.copy2(REAL_BINARY, exe)
            with open(os.path.join(tmp, "xdg", "discord", "launcher_settings.toml"), "w") as f:
                f.write('distribution = "app"\n')
            orig = sha(exe)

            r = run_cli(["--check"], os.path.join(tmp, "xdg"))
            self.assertEqual(r.returncode, 0, out(r))
            self.assertIn("not patched", out(r))
            self.assertIn(orig, out(r))

            r = run_cli(["--no-open"], os.path.join(tmp, "xdg"))
            self.assertEqual(r.returncode, 0, out(r))
            self.assertIn("Patch applied", out(r))
            patched = sha(exe)
            self.assertNotEqual(patched, orig)
            r = run_cli(["--check"], os.path.join(tmp, "xdg"))
            self.assertIn("PATCHED (gate disabled)", out(r))
            self.assertIn(patched, out(r))

            r = run_cli(["--revert", "--no-open"], os.path.join(tmp, "xdg"))
            self.assertEqual(r.returncode, 0, out(r))
            self.assertIn("Revert OK", out(r))
            self.assertEqual(sha(exe), orig)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
