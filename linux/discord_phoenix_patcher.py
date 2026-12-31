#!/usr/bin/env python3
"""Discord Phoenix Patcher for Linux: NOPs the 2026-11-phoenix-app-access gate in
bin/discord-phoenix (2 bytes), backs it up as discord-phoenix.orig-gate, and can revert.
Port of patcher/Program.cs; standard library only, no networking.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import time
from dataclasses import dataclass

EXPERIMENT_KEY = b"2026-11-phoenix-app-access"
BACKUP_SUFFIX = ".orig-gate"
LAUNCHER_SETTINGS_FILE = "launcher_settings.toml"
BINARY_NAME = "discord-phoenix"
BINARY_REL = os.path.join("bin", BINARY_NAME)

# XDG config folders of the channels (same names the client uses).
CHANNEL_DIRS = ("discord", "discordptb", "discordcanary", "discorddevelopment")

# How far before the `lea` the `test al, al` may sit. The gate's `je` is a
# short jump (rel8 <= 0x7F), so the whole pattern must be within reach.
PATTERN_WINDOW = 132

# Gate routine on the Linux build (2.0.102204 / 2.0.102170):
#   84 c0                     test al, al
#   74 10                     je   +0x10            <-- 90 90
#   c6 03 02                  mov  byte [rbx], 2    (2 = allowed)
#   48 c7 43 08 00 00 00 00   mov  qword [rbx+8], 0
#   e9 47 01 00 00            jmp  ...
#   ...
#   48 8d 15 .. .. .. ..      lea  rdx, [rip+disp32] -> "2026-11-phoenix-app-access"
# Windows uses [rsi] / lea r8; any base register and any LEA register are accepted.

_ELF_MACHINE_X86_64 = 62
_ELF_TYPE_EXEC = 2
_ELF_TYPE_DYN = 3
_PT_LOAD = 1
_PF_X = 0x1

_VERSION_DIR_RE = re.compile(r"^phoenix-(\d+(?:\.\d+)+)", re.IGNORECASE)
_LEA_RE = re.compile(rb"[\x48-\x4f]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")


class ElfError(Exception):
    """Raised when the file is not a usable 64-bit little-endian x86-64 ELF."""


@dataclass(frozen=True)
class Segment:
    offset: int
    vaddr: int
    filesz: int
    memsz: int
    flags: int


class ElfImage:
    """Minimal ELF64 reader: just the PT_LOAD segments, for offset <-> VA mapping."""

    def __init__(self, segments, size):
        self._segments = segments
        self._size = size

    @classmethod
    def parse(cls, data):
        if len(data) < 64 or data[:4] != b"\x7fELF":
            raise ElfError("The file is not a valid ELF binary (not a Linux executable).")
        if data[4] != 2:
            raise ElfError("The file is not a 64-bit ELF (only x86-64 is supported).")
        if data[5] != 1:
            raise ElfError("The file is not a little-endian ELF.")
        e_type, e_machine = struct.unpack_from("<HH", data, 16)
        if e_machine != _ELF_MACHINE_X86_64:
            raise ElfError("The file is not an x86-64 ELF (only x86-64 is supported).")
        if e_type not in (_ELF_TYPE_EXEC, _ELF_TYPE_DYN):
            raise ElfError("The file is not an ELF executable or PIE.")
        if len(data) < 0x40:
            raise ElfError("The file is not a valid ELF binary (truncated header).")
        e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
        if e_phentsize < 56 or e_phnum == 0 or e_phoff + e_phnum * e_phentsize > len(data):
            raise ElfError("The file is not a valid ELF binary (bad program headers).")
        segments = []
        for i in range(e_phnum):
            o = e_phoff + i * e_phentsize
            (p_type, p_flags, p_offset, p_vaddr, _p_paddr,
             p_filesz, p_memsz, _p_align) = struct.unpack_from("<IIQQQQQQ", data, o)
            if p_type == _PT_LOAD and p_filesz > 0:
                segments.append(Segment(p_offset, p_vaddr, p_filesz, p_memsz, p_flags))
        if not segments:
            raise ElfError("The ELF has no loadable segments.")
        return cls(segments, len(data))

    def offset_to_va(self, off):
        for s in self._segments:
            if s.offset <= off < s.offset + s.filesz:
                return s.vaddr + (off - s.offset)
        return None

    def is_exec_offset(self, off):
        return any(
            (s.flags & _PF_X) and s.offset <= off < s.offset + s.filesz
            for s in self._segments
        )


@dataclass(frozen=True)
class GateScan:
    patched: bool = False
    check_offset: int = 0      # file offset of `test al, al` (84 c0)
    je_offset: int = 0         # file offset of the `je` (74 rel) / the two NOPs
    lea_offset: int = 0        # file offset of the `lea reg, [rip+disp32]` to the key
    rel_byte: int = 0          # original je rel8 (recomputed when already patched)
    check_va: int = 0          # virtual address of `test al, al`
    lea_va: int = 0            # virtual address of the lea
    error: str | None = None


def _match_gate_at(data, p, lea):
    """Check the gate routine at `p` whose `je` must land on the lea at `lea`.

    Returns (je_offset, rel8, patched) or None.
    """
    if p < 0 or p + 16 > len(data):
        return None
    if data[p] != 0x84 or data[p + 1] != 0xC0:            # test al, al
        return None
    b2, b3 = data[p + 2], data[p + 3]
    if b2 == 0x74:                                        # je rel8
        rel = b3
        if p + 4 + rel != lea:                            # must land exactly on the lea
            return None
        patched = False
    elif b2 == 0x90 and b3 == 0x90:                       # already patched: 90 90
        rel = lea - (p + 4)
        if rel < 0 or rel > 0x7F:                         # sane rel8
            return None
        patched = True
    else:
        return None
    if data[p + 4] != 0xC6:                               # mov byte [rX], 2
        return None
    m1 = data[p + 5]
    if (m1 & 0xF8) != 0x00:                               # mod=00, reg=000
        return None
    if (m1 & 0x07) in (4, 5):                             # SIB / RIP-relative: not a plain [reg]
        return None
    if data[p + 6] != 0x02:                               # imm8 = 2 (allowed)
        return None
    if data[p + 7] != 0x48 or data[p + 8] != 0xC7:        # REX.W mov qword [rX+disp8], imm32
        return None
    m2 = data[p + 9]
    if (m2 & 0xF8) != 0x40 or (m2 & 0x07) != (m1 & 0x07):  # same register, mod=01 disp8
        return None
    if data[p + 10] != 0x08 or data[p + 11:p + 15] != b"\x00\x00\x00\x00":
        return None
    if data[p + 15] != 0xE9:                              # jmp rel32
        return None
    return p + 2, rel, patched


def scan_gate(data):
    """Locate (or verify) the access-gate routine. Never modifies anything."""
    try:
        elf = ElfImage.parse(data)
    except ElfError as e:
        return GateScan(error=str(e))

    # 1. Every virtual address of the experiment key string.
    key_vas = set()
    kpos = 0
    while True:
        idx = data.find(EXPERIMENT_KEY, kpos)
        if idx < 0:
            break
        va = elf.offset_to_va(idx)
        if va is not None:
            key_vas.add(va)
        kpos = idx + 1
    if not key_vas:
        return GateScan(error='Experiment string "%s" not found in the binary.'
                        % EXPERIMENT_KEY.decode("ascii"))

    # 2. Every RIP-relative LEA in executable code that points at the key.
    lea_offsets = []
    for m in _LEA_RE.finditer(data):
        i = m.start()
        if i + 7 > len(data) or not elf.is_exec_offset(i):
            continue
        va = elf.offset_to_va(i)
        if va is None:
            continue
        disp = struct.unpack_from("<i", data, i + 3)[0]
        if va + 7 + disp in key_vas:
            lea_offsets.append(i)
    if not lea_offsets:
        return GateScan(error="The experiment string exists but no LEA instruction references it.")

    # 3. The decision routine right before one of those LEAs.
    found = []
    for lea in lea_offsets:
        for p in range(max(0, lea - PATTERN_WINDOW), lea):
            hit = _match_gate_at(data, p, lea)
            if hit is not None:
                found.append((hit[0], hit[1], hit[2], lea))
    found = list(dict.fromkeys(found))
    if not found:
        return GateScan(error="Pattern test al,al; je; mov byte [rX],2 ... not found near the experiment key.")
    if len(found) > 1:
        # With several matches, prefer the unpatched one; if still ambiguous, abort.
        unpatched = [f for f in found if not f[2]]
        if len(unpatched) == 1:
            found = unpatched
        else:
            return GateScan(error="Ambiguous pattern: %d matches at offsets %s" % (
                len(found), ", ".join("0x%X" % (f[0] - 2) for f in found)))

    je_off, rel, patched, lea = found[0]
    check_off = je_off - 2
    return GateScan(
        patched=patched,
        check_offset=check_off,
        je_offset=je_off,
        lea_offset=lea,
        rel_byte=rel,
        check_va=elf.offset_to_va(check_off) or 0,
        lea_va=elf.offset_to_va(lea) or 0,
        error=None,
    )


# ------------------------------------------------------------------ locate installation

def config_root():
    """$XDG_CONFIG_HOME (if absolute) or ~/.config."""
    xdg = os.environ.get("XDG_CONFIG_HOME", "")
    if xdg and os.path.isabs(os.path.expanduser(xdg)):
        return os.path.expanduser(xdg)
    return os.path.join(os.path.expanduser("~"), ".config")


def versioned_phoenix_dirs(root):
    """[(version_tuple, exe_path)] for phoenix-<x.y.z>/bin/discord-phoenix under root, newest first."""
    result = []
    try:
        names = os.listdir(root)
    except OSError:
        return result
    for name in names:
        m = _VERSION_DIR_RE.match(name)
        if not m:
            continue
        exe = os.path.join(root, name, BINARY_REL)
        if not os.path.isfile(exe):
            continue
        ver = tuple(int(part) for part in m.group(1).split("."))
        result.append((ver, exe))
    result.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return result


def _is_appimage(path):
    try:
        with open(path, "rb") as f:
            head = f.read(16)
    except OSError:
        return False
    return head[8:11] == b"AI\x02" or path.lower().endswith(".appimage")


def _wrapper_target(path):
    """If `path` is the small `Discord` shell wrapper (exec .../bin/discord-phoenix), return that binary."""
    try:
        if os.path.getsize(path) > 8192:
            return None
        with open(path, "rb") as f:
            head = f.read(8192)
    except OSError:
        return None
    if head[:4] == b"\x7fELF" or b"bin/discord-phoenix" not in head:
        return None
    cand = os.path.join(os.path.dirname(path), BINARY_REL)
    return cand if os.path.isfile(cand) else None


def find_phoenix(hint):
    """Return (exe_path, error). Auto-detects the official launcher layout when hint is None."""
    if hint:
        h = os.path.expandvars(os.path.expanduser(hint.strip().strip('"\'')))
        if os.path.isfile(h):
            if _is_appimage(h):
                return None, ('"%s" is an AppImage. AppImages are read-only squashfs images and cannot be '
                              'patched in place; use a folder install (e.g. '
                              '~/.config/discord/phoenix-<version>/bin/discord-phoenix) instead.' % h)
            wrapped = _wrapper_target(h)
            if wrapped is not None:
                return os.path.realpath(wrapped), None
            return os.path.realpath(h), None
        if os.path.isdir(h):
            for cand in (os.path.join(h, BINARY_REL),
                         os.path.join(h, "files", BINARY_REL),
                         os.path.join(h, "usr", BINARY_REL),
                         os.path.join(h, BINARY_NAME)):
                if os.path.isfile(cand):
                    return os.path.realpath(cand), None
            cands = [(ver, True, exe) for ver, exe in versioned_phoenix_dirs(h)]
            if not cands:
                cands = _channel_candidates(h)
            if cands:
                cands.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)
                return os.path.realpath(cands[0][2]), None
            return None, '%s not found in "%s".' % (BINARY_NAME, h)
        return None, 'The given path does not exist: "%s".' % h

    root = config_root()
    if not os.path.isdir(root):
        return None, '"%s" does not exist. Is Discord Phoenix installed?' % root
    cands = _channel_candidates(root)
    if not cands:
        searched = ", ".join(os.path.join(root, c) for c in CHANNEL_DIRS)
        return None, "No phoenix-* folders containing %s inside: %s." % (BINARY_REL, searched)
    cands.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)
    return os.path.realpath(cands[0][2]), None


def _channel_candidates(root):
    """(version_tuple, is_stable, exe) for every channel folder under a config root."""
    cands = []
    for channel in CHANNEL_DIRS:
        for ver, exe in versioned_phoenix_dirs(os.path.join(root, channel)):
            cands.append((ver, channel == "discord", exe))
    return cands


@dataclass(frozen=True)
class Layout:
    exe: str
    home_dir: str          # folder holding bin/ and lib/discord-phoenix/ (or dirname(exe))
    version: str | None    # "2.0.102204" when the build lives in phoenix-<version>/
    launcher_root: str | None  # folder holding launcher_settings.toml (official launcher layout only)


def _is_package_root(cand):
    return (os.path.isdir(os.path.join(cand, "lib", "discord-phoenix"))
            or os.path.isfile(os.path.join(cand, "discord-packaging.json"))
            or os.path.isfile(os.path.join(cand, "Discord")))


def layout_for(exe):
    exe = os.path.realpath(exe)
    parent = os.path.dirname(exe)
    home = parent
    if os.path.basename(parent) == "bin":
        cand = os.path.dirname(parent)
        if _is_package_root(cand):
            home = cand
    version = None
    launcher_root = None
    m = _VERSION_DIR_RE.match(os.path.basename(home))
    if m:
        version = m.group(1)
        cand = os.path.dirname(home)
        # Only treat the parent as a launcher root when it really looks like one
        # (~/.config/discord, ~/.config/discordptb, ...), so unpacking a build into
        # an arbitrary folder never writes a stray launcher_settings.toml there.
        if (os.path.basename(cand).lower() in CHANNEL_DIRS
                or os.path.exists(os.path.join(cand, LAUNCHER_SETTINGS_FILE))
                or os.path.exists(os.path.join(cand, "Discord"))):
            launcher_root = cand
    return Layout(exe=exe, home_dir=home, version=version, launcher_root=launcher_root)


# ------------------------------------------------------------------ running processes

def _iter_processes():
    """Yield (pid, exe_path) for processes whose executable link is readable (/proc based)."""
    if not os.path.isdir("/proc"):
        return
    try:
        names = os.listdir("/proc")
    except OSError:
        return
    me = os.getpid()
    for name in names:
        if not name.isdigit():
            continue
        pid = int(name)
        if pid == me:
            continue
        try:
            exe = os.readlink("/proc/%s/exe" % name)
        except OSError:
            continue
        if exe.endswith(" (deleted)"):
            exe = exe[:-len(" (deleted)")]
        if exe:
            yield pid, exe


def find_running_phoenix(layout):
    """Phoenix client (and its helpers under lib/discord-phoenix/) running from this build."""
    helper_prefix = os.path.join(layout.home_dir, "lib", "discord-phoenix") + os.sep
    pids = []
    for pid, exe in _iter_processes():
        if exe == layout.exe or exe.startswith(helper_prefix):
            pids.append(pid)
    return pids


def find_electron_processes(layout):
    """Processes of the old Electron client: <launcher_root>/app-x.y.z/..."""
    root = layout.launcher_root
    if not root:
        return []
    prefix = root + os.sep
    pids = []
    for pid, exe in _iter_processes():
        if not exe.startswith(prefix):
            continue
        top = exe[len(prefix):].split(os.sep, 1)[0]
        if top.lower().startswith("app-"):
            pids.append(pid)
    return pids


def _alive(pid):
    try:
        with open("/proc/%d/stat" % pid, "rb") as f:
            stat = f.read()
    except OSError:
        return False
    rp = stat.rfind(b")")
    if rp != -1 and stat[rp + 2:rp + 3] == b"Z":
        return False  # zombie: already dead, just not reaped
    return True


def terminate_processes(pids):
    """SIGTERM, wait, SIGKILL survivors. Returns the PIDs that are still alive."""
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    deadline = time.time() + 4.0
    while time.time() < deadline and any(_alive(p) for p in pids):
        time.sleep(0.1)
    for pid in pids:
        if _alive(pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
    deadline = time.time() + 3.0
    while time.time() < deadline and any(_alive(p) for p in pids):
        time.sleep(0.1)
    return [p for p in pids if _alive(p)]


def ensure_phoenix_closed(layout):
    """Returns (ok, closed_any). Asks before closing; SIGTERM then SIGKILL."""
    running = find_running_phoenix(layout)
    if not running:
        return True, False
    print()
    print("Phoenix is running (PID %s) and must be closed to modify %s."
          % (", ".join(str(p) for p in running), BINARY_NAME))
    if not confirm("Close it now? [Y/N] (Enter = Y): ", True):
        print("Close it manually and run the patcher again.")
        return False, False
    survivors = terminate_processes(running)
    time.sleep(0.5)
    still = sorted(set(survivors) | set(find_running_phoenix(layout)))
    if still:
        print("ERROR: could not close Phoenix (PID %s). Close it manually (or run with sudo if it "
              "belongs to another user) and try again." % ", ".join(str(p) for p in still),
              file=sys.stderr)
        return False, True
    return True, True


def maybe_relaunch(did_close, layout, label, no_open):
    if not did_close:
        return
    print()
    if no_open:
        return
    if not confirm("Open %s now? [Y/N] (Enter = Y): " % label, True):
        return
    start_discord(layout)


def offer_switch_or_open(layout, launcher_set, no_open):
    """Phoenix was not running: offer to switch from Electron, or just open Phoenix."""
    if no_open:
        return
    print()
    electron = find_electron_processes(layout) if launcher_set else []
    if electron:
        print("Discord (Electron) is running (PID %s)." % ", ".join(str(p) for p in electron))
        if confirm("Close it and switch to Phoenix now? [Y/N] (Enter = Y): ", True):
            terminate_processes(electron)
            time.sleep(1.0)
            start_discord(layout)
        else:
            print("When you want to use Phoenix: close Electron and open Discord as usual.")
        return
    if not find_running_phoenix(layout):
        if confirm("Open Phoenix now? [Y/N] (Enter = Y): ", True):
            start_discord(layout)


def start_discord(layout):
    # A GUI started as root lands in the wrong session; let the user open it.
    if os.name == "posix" and os.geteuid() == 0 and os.environ.get("SUDO_USER") not in (None, "", "root"):
        print("Running as root: open Discord normally as your user.")
        return
    start, cwd, launcher_ok = layout.exe, layout.home_dir, False
    if layout.launcher_root:
        root_launcher = os.path.join(layout.launcher_root, "Discord")
        settings = os.path.join(layout.launcher_root, LAUNCHER_SETTINGS_FILE)
        try:
            same = os.path.exists(root_launcher) and os.path.samefile(root_launcher, layout.exe)
        except OSError:
            same = False
        # The root launcher (~/.config/discord/Discord) starts Phoenix or Electron
        # according to launcher_settings.toml.
        if (os.path.isfile(root_launcher) and os.access(root_launcher, os.X_OK)
                and os.path.exists(settings) and not same):
            start, cwd, launcher_ok = root_launcher, layout.launcher_root, True
    try:
        subprocess.Popen(
            [start],
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
        print("Started the Discord launcher (%s)." % start if launcher_ok else "Started: %s" % start)
    except OSError as e:
        print("Could not open it automatically: %s. Open it manually." % e)


# ------------------------------------------------------------------ launcher_settings.toml

def describe_launcher(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
        m = re.search(r'(?m)^\s*distribution\s*=\s*"([^"]*)"', text)
        return 'distribution = "%s"' % m.group(1) if m else "no distribution key"
    except OSError as e:
        return "unreadable (%s)" % e


def set_launcher_distribution(root_dir, value):
    """Write/update the root `distribution` key in launcher_settings.toml, preserving the rest.

    Returns (ok, error).
    """
    path = os.path.join(root_dir, LAUNCHER_SETTINGS_FILE)
    new_line = 'distribution = "%s"' % value
    try:
        text = ""
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8", errors="replace", newline="") as f:
                text = f.read()
        lines = text.split("\n") if text else []

        replaced = False
        first_table = len(lines)
        for i, raw in enumerate(lines):
            if raw.strip().startswith("["):
                first_table = i
                break
        for i in range(first_table):
            line = lines[i].rstrip("\r")
            m = re.match(r"^(\s*)distribution\s*=", line)
            if m:
                ending = "\r" if lines[i].endswith("\r") else ""
                lines[i] = m.group(1) + new_line + ending
                replaced = True
                break

        if replaced:
            result = "\n".join(lines)
        elif not text:
            result = new_line + "\n"
        else:
            result = new_line + "\n" + text

        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(result)
        return True, None
    except OSError as e:
        return False, str(e)


def apply_launcher(layout, value):
    """Set distribution in the launcher settings when the layout has a launcher root."""
    if not layout.launcher_root:
        return False
    ok, err = set_launcher_distribution(layout.launcher_root, value)
    if ok:
        print('Launcher          : distribution = "%s" in %s' % (value, LAUNCHER_SETTINGS_FILE))
        return True
    print("Launcher warning  : %s" % err)
    return False


# ------------------------------------------------------------------ utilities

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def write_in_place(path, offset, payload):
    """Overwrite bytes at `offset`, keeping inode, mode and owner."""
    with open(path, "r+b") as f:
        f.seek(offset)
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())


def restore_from_backup(backup, exe):
    """Copy the backup over exe in place, keeping exe's mode and owner."""
    with open(backup, "rb") as src, open(exe, "r+b") as dst:
        shutil.copyfileobj(src, dst, 1 << 20)
        dst.truncate()
        dst.flush()
        os.fsync(dst.fileno())


def confirm(prompt, default_yes):
    if not sys.stdin.isatty():
        return default_yes
    try:
        s = input(prompt)
    except EOFError:
        return default_yes
    s = s.strip().lower()
    if not s:
        return default_yes
    return s[0] in ("s", "y", "j")


def pause_if_interactive():
    if not sys.stdin.isatty():
        return
    print()
    try:
        input("Press Enter to exit...")
    except EOFError:
        pass


def print_help():
    prog = os.path.basename(sys.argv[0]) or "discord_phoenix_patcher.py"
    print("Discord Phoenix Patcher (Linux) - unlocks Discord Phoenix (gate 2026-11-phoenix-app-access)")
    print()
    print("Usage: %s [options] [path to bin/discord-phoenix or Phoenix folder]" % prog)
    print()
    print("No options: finds Phoenix, makes a backup (discord-phoenix.orig-gate), applies the patch")
    print("            (74 10 -> 90 90 on the access check's je) and sets the launcher")
    print('            to Phoenix mode (distribution = "phoenix").')
    print()
    print("Options:")
    print("  --check, -c         Only show the current status (changes nothing).")
    print('  --revert, -r        Undo the patch (restore the original and distribution = "app").')
    print("  --path <path>, -p   Path to bin/discord-phoenix or the Phoenix folder.")
    print("  --no-launcher       Leave launcher_settings.toml untouched.")
    print("  --no-open           Don't open Discord afterwards or offer to close the Electron client.")
    print("  --help, -h          Show this help.")
    print()
    print("Auto-detection looks in $XDG_CONFIG_HOME/discord/phoenix-<version>/ (and the PTB,")
    print("Canary and Development folders), newest version first.")


def _configure_stdio():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
        except (AttributeError, ValueError, OSError):
            pass


def _print_scan_summary(scan, current_sha):
    print("Status            : %s" % ("PATCHED (gate disabled)" if scan.patched else "not patched (gate active)"))
    print("Check offset      : 0x%X  (VA 0x%X; original je: 74 %02X -> NOP 90 90)"
          % (scan.check_offset, scan.check_va, scan.rel_byte))
    print("Current SHA256    : %s" % current_sha)


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    _configure_stdio()

    revert = check = no_launcher = no_open = False
    hint = None
    i = 0
    while i < len(argv):
        a = argv[i]
        low = a.lower()
        if low in ("--revert", "-r"):
            revert = True
        elif low in ("--check", "-c"):
            check = True
        elif low == "--no-launcher":
            no_launcher = True
        elif low == "--no-open":
            no_open = True
        elif low in ("--help", "-h", "/?"):
            print_help()
            return 0
        elif low.startswith("--path="):
            hint = a[len("--path="):]
        elif low in ("--path", "-p"):
            if i + 1 >= len(argv):
                print("Unrecognized argument: %s (missing value)" % a, file=sys.stderr)
                print_help()
                return 1
            i += 1
            hint = argv[i]
        elif not a.startswith("-") and hint is None:
            hint = a  # path passed by hand
        else:
            print("Unrecognized argument: %s" % a, file=sys.stderr)
            print_help()
            return 1
        i += 1

    print("Discord Phoenix Patcher (Linux) — access gate bypass (experiment 2026-11-phoenix-app-access)")
    print("=" * 78)

    exe, find_error = find_phoenix(hint)
    if exe is None:
        print("ERROR: " + (find_error or "No Discord Phoenix installation found."), file=sys.stderr)
        print("Hint: pass the path to %s or its folder, or use --path <path>." % BINARY_REL, file=sys.stderr)
        print("E.g.: ./discord_phoenix_patcher.py --path ~/.config/discord/phoenix-2.0.102204", file=sys.stderr)
        return 1

    layout = layout_for(exe)
    backup = exe + BACKUP_SUFFIX

    print("Phoenix found     : %s" % exe)
    if layout.version:
        print("Version           : %s" % layout.version)

    try:
        data = read_bytes(exe)
    except OSError as e:
        print("ERROR: cannot read %s: %s" % (exe, e), file=sys.stderr)
        return 1
    current_sha = sha256_bytes(data)

    scan = scan_gate(data)
    if scan.error is not None:
        print("ERROR: " + scan.error, file=sys.stderr)
        print("This file does not look like Discord Phoenix for Linux with the expected gate, "
              "or it is an unrecognized version.", file=sys.stderr)
        return 1

    _print_scan_summary(scan, current_sha)

    # ------------------------------------------------------------ --check
    if check:
        if os.path.exists(backup):
            try:
                bsha = sha256_file(backup)
            except OSError as e:
                bsha = "unreadable (%s)" % e
            print("Backup            : %s" % backup)
            print("Backup SHA256     : %s" % bsha)
        else:
            print("Backup            : (none)")
        if layout.launcher_root:
            lsettings = os.path.join(layout.launcher_root, LAUNCHER_SETTINGS_FILE)
            print("Launcher          : %s" % (
                describe_launcher(lsettings) if os.path.exists(lsettings)
                else "launcher_settings.toml does not exist"))
        else:
            print("Launcher          : (not managed; no official launcher layout detected)")
        return 0

    # ------------------------------------------------------------ --revert
    if revert:
        if not scan.patched:
            print("Nothing to revert: the binary is not patched.")
            if not no_launcher:
                apply_launcher(layout, "app")
            return 0

        ok, closed = ensure_phoenix_closed(layout)
        if not ok:
            print("Revert not applied (Phoenix is still running).", file=sys.stderr)
            return 1

        # Prefer restoring the backup if it is an original binary of the same build;
        # otherwise rebuild the `je` using the rel8 computed to the `lea`.
        restored_from_backup = False
        if os.path.exists(backup):
            try:
                b = read_bytes(backup)
                bs = scan_gate(b)
                if bs.error is None and bs.patched is False and len(b) == len(data):
                    restore_from_backup(backup, exe)
                    restored_from_backup = True
            except OSError as e:
                print("Warning: could not use the backup (%s); rebuilding the je instead." % e,
                      file=sys.stderr)

        if not restored_from_backup:
            try:
                d = read_bytes(exe)
                s = scan_gate(d)
                if s.error is not None or not s.patched:
                    print("ERROR: could not rebuild the original jump.", file=sys.stderr)
                    return 1
                write_in_place(exe, s.je_offset, bytes((0x74, s.rel_byte)))
            except OSError as e:
                print("ERROR: could not rebuild the original jump: %s" % e, file=sys.stderr)
                return 1

        try:
            restored = read_bytes(exe)
        except OSError as e:
            print("ERROR: cannot read back %s: %s" % (exe, e), file=sys.stderr)
            return 1
        vs = scan_gate(restored)
        if vs.error is not None or vs.patched:
            print("ERROR: verification after reverting failed.", file=sys.stderr)
            return 1
        print()
        print("Revert OK (%s)." % ("restored from " + os.path.basename(backup)
                                  if restored_from_backup else "je rebuilt"))
        print("Restored SHA256   : %s" % sha256_bytes(restored))

        if not no_launcher:
            apply_launcher(layout, "app")

        maybe_relaunch(closed, layout, "Discord", no_open)
        pause_if_interactive()
        return 0

    # ------------------------------------------------------------ patch
    if scan.patched:
        print("The binary is already patched; leaving it untouched.")
        if os.path.exists(backup):
            print("Backup available  : %s" % backup)

        launcher_set_already = False
        if not no_launcher and layout.launcher_root:
            launcher_set_already = apply_launcher(layout, "phoenix")
        offer_switch_or_open(layout, launcher_set_already, no_open)
        pause_if_interactive()
        return 0

    ok, was_closed = ensure_phoenix_closed(layout)
    if not ok:
        print("Patch not applied (Phoenix is still running).", file=sys.stderr)
        return 1

    try:
        # Read again in case the file changed while Phoenix was closing.
        before = read_bytes(exe)
        pre = scan_gate(before)
        if pre.error is not None or pre.patched:
            print("ERROR: " + (pre.error or "the file changed state unexpectedly."), file=sys.stderr)
            return 1
        orig_sha = sha256_bytes(before)

        # Back up the original (always matches the binary being patched).
        shutil.copy2(exe, backup)
        if sha256_file(backup) != orig_sha:
            print("ERROR: the backup does not match the original; not patching.", file=sys.stderr)
            return 1

        # Apply: 74 rel -> 90 90 at the je position.
        je_off = pre.je_offset
        if before[je_off] != 0x74:
            print("ERROR: expected 74 at 0x%X but found %02X." % (je_off, before[je_off]), file=sys.stderr)
            return 1
        write_in_place(exe, je_off, b"\x90\x90")
    except OSError as e:
        print("ERROR: %s" % e, file=sys.stderr)
        if isinstance(e, PermissionError):
            print("Hint: if Phoenix is installed system-wide (e.g. /opt/discord-phoenix), run this "
                  "patcher with sudo.", file=sys.stderr)
        return 1

    # Independent verification, reading back from disk.
    try:
        after = read_bytes(exe)
    except OSError as e:
        print("ERROR: cannot read back %s: %s" % (exe, e), file=sys.stderr)
        return 1
    post = scan_gate(after)
    if post.error is not None or not post.patched or post.check_offset != pre.check_offset:
        print("ERROR: verification after patching failed; restoring backup...", file=sys.stderr)
        try:
            restore_from_backup(backup, exe)
        except OSError:
            pass
        return 1
    if len(after) != len(before):
        print("ERROR: the file size changed; restoring backup...", file=sys.stderr)
        try:
            restore_from_backup(backup, exe)
        except OSError:
            pass
        return 1

    new_sha = sha256_bytes(after)
    print()
    print("Patch applied     : 74 %02X -> 90 90 at offset 0x%X (VA 0x%X)"
          % (pre.rel_byte, je_off, pre.check_va + 2))
    print("Original SHA256   : %s" % orig_sha)
    print("Patched SHA256    : %s" % new_sha)
    print("Backup            : %s" % backup)

    launcher_set = False
    if not no_launcher and layout.launcher_root:
        launcher_set = apply_launcher(layout, "phoenix")

    print()
    print('DONE. The "No Access" gate is gone: just open Discord Phoenix.')
    print("To revert: %s --revert" % (os.path.basename(sys.argv[0]) or "discord_phoenix_patcher.py"))

    if was_closed:
        maybe_relaunch(True, layout, "Phoenix", no_open)
    else:
        offer_switch_or_open(layout, launcher_set, no_open)
    pause_if_interactive()
    return 0


if __name__ == "__main__":
    sys.exit(main())
