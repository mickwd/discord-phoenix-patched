import contextlib
import importlib.util
import io
import os
import shutil
import subprocess
import tempfile
import unittest
from importlib.machinery import SourceFileLoader
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def load_tool():
    loader = SourceFileLoader("tool", os.path.join(ROOT, "discord-phoenix-patcher"))
    spec = importlib.util.spec_from_loader("tool", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


from helpers import make_blob


def read_exe(path):
    with open(path, "rb") as f:
        return f.read()


def write_blob(path, blob):
    with open(path, "wb") as f:
        f.write(blob)



class FindGateTests(unittest.TestCase):
    def test_finds_original_rsi(self):
        g = load_tool().find_gate(make_blob(reg=6))
        self.assertIsNone(g.error)
        self.assertFalse(g.patched)
        self.assertEqual(g.check_off, 0x1000)
        self.assertEqual(g.rel, 0x10)

    def test_finds_patched_rbx(self):
        g = load_tool().find_gate(make_blob(reg=3, patch=True))
        self.assertIsNone(g.error)
        self.assertTrue(g.patched)
        self.assertEqual(g.check_off, 0x1000)

    def test_missing_pattern(self):
        g = load_tool().find_gate(b"\x90" * 0x3000)
        self.assertIsNotNone(g.error)

    def test_ambiguous_pattern(self):
        g = load_tool().find_gate(make_blob() + b"\x00" * 0x100 + make_blob(pattern_off=0x3000, key_off=0x4000))
        self.assertIsNotNone(g.error)

    def test_je_must_land_on_lea(self):
        g = load_tool().find_gate(make_blob(rel=0x20))
        self.assertIsNotNone(g.error)


class PatchRevertTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.exe = os.path.join(self.t.name, "discord-phoenix")
        write_blob(self.exe, make_blob(reg=3))
        self.tool = load_tool()

    def test_patch_writes_nops_and_backup(self):
        info = self.tool.patch_binary(self.exe)
        self.assertEqual(read_exe(self.exe)[info.je_off:info.je_off + 2], b"\x90\x90")
        self.assertTrue(os.path.exists(info.backup))
        self.assertEqual(self.tool.sha256_file(info.backup), info.orig_sha)

    def test_patch_twice_is_noop(self):
        self.tool.patch_binary(self.exe)
        with self.assertRaises(self.tool.PatcherError):
            self.tool.patch_binary(self.exe)

    def test_revert_restores_backup(self):
        info = self.tool.patch_binary(self.exe)
        r = self.tool.revert_binary(self.exe)
        self.assertTrue(r.restored_from_backup)
        self.assertEqual(self.tool.sha256_file(self.exe), info.orig_sha)

    def test_revert_rebuilds_je_when_backup_stale(self):
        self.tool.patch_binary(self.exe)
        with open(self.exe, "ab") as f:
            f.write(b"\x00")  # Laenge geaendert -> Backup unpassend
        r = self.tool.revert_binary(self.exe)
        self.assertFalse(r.restored_from_backup)
        g = self.tool.find_gate(read_exe(self.exe))
        self.assertFalse(g.patched)

    def test_patch_fails_without_pattern(self):
        with open(self.exe, "wb") as f:
            f.write(b"\x90" * 0x3000)
        with self.assertRaises(self.tool.PatcherError):
            self.tool.patch_binary(self.exe)
        self.assertFalse(os.path.exists(self.exe + ".orig-gate"))


class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.tool = load_tool()

    def test_set_creates_and_preserves(self):
        p = os.path.join(self.t.name, "launcher_settings.toml")
        with open(p, "w") as f:
            f.write('channel = "stable"\n\ndistribution = "app"\n[extra]\nx = 1\n')
        self.assertIsNone(self.tool.set_launcher_distribution(self.t.name, "phoenix"))
        text = read_exe(p).decode()
        self.assertIn('distribution = "phoenix"', text)
        self.assertIn('channel = "stable"', text)
        self.assertIn("[extra]", text)
        self.assertNotIn('distribution = "app"', text)

    def test_describe(self):
        p = os.path.join(self.t.name, "launcher_settings.toml")
        with open(p, "w") as f:
            f.write('distribution = "phoenix"\n')
        self.assertEqual(self.tool.describe_launcher(p), 'distribution = "phoenix"')


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.root = os.path.join(self.t.name, "discord")
        os.makedirs(self.root)
        self.tool = load_tool()

    def test_newest_version_wins(self):
        for v in ("2.0.102170", "2.0.102204"):
            d = os.path.join(self.root, f"phoenix-{v}", "bin")
            os.makedirs(d)
            with open(os.path.join(d, "discord-phoenix"), "wb") as f:
                f.write(b"x")
        loc = self.tool.find_phoenix(None)
        self.assertIn("2.0.102204", loc.exe)

    def test_hint_path(self):
        d = os.path.join(self.root, "phoenix-1.2.3", "bin")
        os.makedirs(d)
        exe = os.path.join(d, "discord-phoenix")
        with open(exe, "wb") as f:
            f.write(b"x")
        self.assertEqual(self.tool.find_phoenix(exe).exe, exe)

    def test_find_processes(self):
        d = os.path.join(self.root, "phoenix-1.0.0", "bin")
        os.makedirs(d)
        exe = os.path.join(d, "discord-phoenix")
        shutil.copy2(shutil.which("sleep"), exe)  # Kopie von sleep IM Phoenix-Ordner
        p = subprocess.Popen([exe, "5"])
        self.addCleanup(p.wait)
        self.assertEqual(self.tool.find_phoenix_processes(exe), [p.pid])
        # ein Prozess ausserhalb des Ordners zaehlt nicht:
        q = subprocess.Popen(["sleep", "5"])
        self.addCleanup(q.wait)
        self.assertNotIn(q.pid, self.tool.find_phoenix_processes(exe))

    def test_confirm_redirected_stdin(self):
        with mock.patch("sys.stdin") as s:
            s.isatty.return_value = False
            self.assertTrue(self.tool.confirm("x? ", True))


class CliTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.root = os.path.join(self.t.name, "discord")
        os.makedirs(self.root)
        self.exe = os.path.join(self.root, "phoenix-2.0.102204", "bin", "discord-phoenix")
        os.makedirs(os.path.dirname(self.exe))
        write_blob(self.exe, make_blob(reg=3))
        self.tool = load_tool()

    def run_cli(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            rc = self.tool.main(list(args))
        return rc, out.getvalue(), err.getvalue()

    def test_check_reports_status(self):
        rc, out, _ = self.run_cli("--check", "--path", self.exe)
        self.assertEqual(rc, 0)
        self.assertIn("not patched", out)
        self.assertIn("0x1000", out)

    def test_patch_then_check(self):
        rc, out, _ = self.run_cli("--path", self.exe, "--no-open")
        self.assertEqual(rc, 0)
        rc, out, _ = self.run_cli("--check", "--path", self.exe)
        self.assertIn("PATCHED", out)
        self.assertTrue(os.path.exists(self.exe + ".orig-gate"))
        toml = read_exe(os.path.join(self.root, "launcher_settings.toml")).decode()
        self.assertIn('distribution = "phoenix"', toml)

    def test_revert(self):
        self.run_cli("--path", self.exe, "--no-open")
        rc, out, _ = self.run_cli("--revert", "--path", self.exe, "--no-open")
        self.assertEqual(rc, 0)
        rc, out, _ = self.run_cli("--check", "--path", self.exe)
        self.assertIn("not patched", out)
        toml = read_exe(os.path.join(self.root, "launcher_settings.toml")).decode()
        self.assertIn('distribution = "app"', toml)

    def test_ambiguous_aborts_without_changes(self):
        with open(self.exe, "ab") as f:
            f.write(make_blob(pattern_off=0x3000, key_off=0x4000))
        rc, _, err = self.run_cli("--path", self.exe, "--no-open")
        self.assertEqual(rc, 1)
        self.assertIn("mbiguous", err)
        self.assertFalse(os.path.exists(self.exe + ".orig-gate"))

    def test_patch_closes_running_phoenix(self):
        # sleep-Kopie im Phoenix-Ordner = "laufendes Phoenix":
        shutil.copy2(shutil.which("sleep"), self.exe + ".run")
        os.replace(self.exe + ".run", self.exe)  # ersetzt das Blob-File voruebergehend
        blob = make_blob(reg=3)
        p = subprocess.Popen([self.exe, "30"])   # laeuft aus dem Phoenix-Ordner
        # Blob zurueckspielen (os.replace umgeht ETXTBSY auf die laufende Datei):
        write_blob(self.exe + ".new", blob)
        os.replace(self.exe + ".new", self.exe)
        rc, out, _ = self.run_cli("--path", self.exe, "--no-open")  # stdin umgeleitet -> Ja
        self.assertEqual(rc, 0)
        p.wait(timeout=10)  # muss zugemacht/abgeraeumt sein
        self.assertEqual(read_exe(self.exe)[0x1002:0x1004], b"\x90\x90")


if __name__ == "__main__":
    unittest.main()