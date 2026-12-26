using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace DiscordPhoenixPatcher;

internal static class Program
{
    private const string ExperimentKey = "2026-11-phoenix-app-access";
    private const string BackupSuffix = ".orig-gate";
    private const string LauncherSettingsFile = "launcher_settings.toml";

    // Exact pattern of the decision routine (x64), found right before the `lea r8` to the key:
    //   84 c0                test al, al
    //   74 10                je   lea            <-- replaced with 90 90
    //   c6 06 02             mov  byte [rsi], 2
    //   48 c7 46 08 00 00 00 00   mov qword [rsi+8], 0
    //   e9 ..                jmp  ..
    // The modrm bytes are validated at runtime, and the je's rel8 must land on the `lea`.

    private static int Main(string[] args)
    {
        try
        {
            Console.OutputEncoding = Encoding.UTF8;
        }
        catch
        {
            // no console attached (should not happen in a console exe)
        }

        bool revert = false, check = false, noLauncher = false, noOpen = false;
        string? hint = null;

        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            switch (a.ToLowerInvariant())
            {
                case "--revert":
                case "-r":
                    revert = true;
                    break;
                case "--check":
                case "-c":
                    check = true;
                    break;
                case "--no-launcher":
                    noLauncher = true;
                    break;
                case "--no-open":
                    noOpen = true;
                    break;
                case "--help":
                case "-h":
                case "/?":
                    PrintHelp();
                    return 0;
                default:
                    if (a.StartsWith("--path=", StringComparison.OrdinalIgnoreCase))
                    {
                        hint = a["--path=".Length..];
                    }
                    else if ((a == "--path" || a == "-p") && i + 1 < args.Length)
                    {
                        hint = args[++i];
                    }
                    else if (!a.StartsWith('-') && hint is null)
                    {
                        hint = a; // path dropped onto the .exe or passed by hand
                    }
                    else
                    {
                        Console.Error.WriteLine($"Unrecognized argument: {a}");
                        PrintHelp();
                        return 1;
                    }
                    break;
            }
        }

        Console.WriteLine("Discord Phoenix Patcher — access gate bypass (experiment 2026-11-phoenix-app-access)");
        Console.WriteLine("==============================================================================");

        string? exe = FindPhoenixExe(hint, out string? findError);
        if (exe is null)
        {
            Console.Error.WriteLine("ERROR: " + (findError ?? "No Discord Phoenix installation found."));
            Console.Error.WriteLine("Hint: pass the path to Discord.exe or its folder, or use --path <path>.");
            Console.Error.WriteLine("E.g.: DiscordPhoenixPatcher.exe --path \"%LOCALAPPDATA%\\Discord\\phoenix-2.0.102170\"");
            return 1;
        }

        string phoenixDir = Path.GetDirectoryName(exe)!;
        string rootDir = Path.GetDirectoryName(phoenixDir) ?? phoenixDir;
        string backup = exe + BackupSuffix;
        string dirName = Path.GetFileName(phoenixDir);
        bool isVersionedDir = Regex.IsMatch(dirName, @"^phoenix-\d+\.\d+", RegexOptions.IgnoreCase);
        string launcherRoot = isVersionedDir ? rootDir : phoenixDir;
        string rootLauncher = Path.Combine(launcherRoot, "Discord.exe");

        Console.WriteLine($"Phoenix found     : {exe}");
        if (isVersionedDir)
            Console.WriteLine($"Version           : {dirName["phoenix-".Length..]}");

        byte[] data = File.ReadAllBytes(exe);
        string currentSha = Sha256Hex(data);

        GateScan scan = GateScan.Run(data);
        if (scan.Error is not null)
        {
            Console.Error.WriteLine("ERROR: " + scan.Error);
            Console.Error.WriteLine("This Discord.exe does not look like Phoenix with the expected gate, or it is an unrecognized version.");
            return 1;
        }

        bool patched = scan.Patched;
        Console.WriteLine($"Status            : {(patched ? "PATCHED (gate disabled)" : "not patched (gate active)")}");
        Console.WriteLine($"Check offset      : 0x{scan.CheckOffset:X}  (original je: 74 {scan.RelByte:X2} -> NOP 90 90)");
        Console.WriteLine($"Current SHA256    : {currentSha}");

        if (check)
        {
            if (File.Exists(backup))
            {
                string bsha = Sha256Hex(File.ReadAllBytes(backup));
                Console.WriteLine($"Backup            : {backup}");
                Console.WriteLine($"Backup SHA256     : {bsha}");
            }
            else
            {
                Console.WriteLine("Backup            : (none)");
            }
            string lsettings = Path.Combine(launcherRoot, LauncherSettingsFile);
            Console.WriteLine($"Launcher          : {(File.Exists(lsettings) ? DescribeLauncher(lsettings) : "launcher_settings.toml does not exist")}");
            return 0;
        }

        if (revert)
        {
            if (!patched)
            {
                Console.WriteLine("Nothing to revert: the binary is not patched.");
                if (!noLauncher && isVersionedDir) SetLauncherDistribution(launcherRoot, "app", out _);
                return 0;
            }

            if (!EnsurePhoenixClosed(exe, out bool closed))
            {
                Console.Error.WriteLine("Revert not applied (Phoenix is still running).");
                return 1;
            }

            // Prefer restoring the backup if it is an original binary of the same build;
            // otherwise rebuild the `je` using the rel8 computed to the `lea`.
            bool restoredFromBackup = false;
            if (File.Exists(backup))
            {
                byte[] b = File.ReadAllBytes(backup);
                GateScan bs = GateScan.Run(b);
                if (bs.Error is null && bs.Patched == false && b.Length == data.Length)
                {
                    File.Copy(backup, exe, overwrite: true);
                    restoredFromBackup = true;
                }
            }

            if (!restoredFromBackup)
            {
                byte[] d = File.ReadAllBytes(exe);
                GateScan s = GateScan.Run(d);
                if (s.Error is not null || !s.Patched)
                {
                    Console.Error.WriteLine("ERROR: could not rebuild the original jump.");
                    return 1;
                }
                d[s.CheckOffset + 2] = 0x74;
                d[s.CheckOffset + 3] = s.RelByte;
                File.WriteAllBytes(exe, d);
            }

            byte[] restored = File.ReadAllBytes(exe);
            GateScan vs = GateScan.Run(restored);
            if (vs.Error is not null || vs.Patched)
            {
                Console.Error.WriteLine("ERROR: verification after reverting failed.");
                return 1;
            }
            Console.WriteLine();
            Console.WriteLine($"Revert OK ({(restoredFromBackup ? "restored from " + Path.GetFileName(backup) : "je rebuilt")}).");
            Console.WriteLine($"Restored SHA256   : {Sha256Hex(restored)}");

            if (!noLauncher && isVersionedDir)
            {
                if (SetLauncherDistribution(launcherRoot, "app", out string? le))
                    Console.WriteLine("Launcher          : distribution = \"app\" (back to the Electron client).");
                else
                    Console.WriteLine("Launcher warning  : " + le);
            }

            MaybeRelaunch(closed, launcherRoot, rootLauncher, exe, "Discord", noOpen);
            PauseIfInteractive();
            return 0;
        }

        // ---------------- Patch ----------------
        if (patched)
        {
            Console.WriteLine("The binary is already patched; leaving it untouched.");
            if (File.Exists(backup))
                Console.WriteLine($"Backup available  : {backup}");

            bool launcherSetAlready = false;
            if (!noLauncher && isVersionedDir)
            {
                if (SetLauncherDistribution(launcherRoot, "phoenix", out string? le))
                {
                    Console.WriteLine("Launcher          : distribution = \"phoenix\" in launcher_settings.toml");
                    launcherSetAlready = true;
                }
                else
                    Console.WriteLine("Launcher warning  : " + le);
            }
            OfferSwitchOrOpen(launcherRoot, rootLauncher, exe, rootDir, launcherSetAlready, noOpen);
            PauseIfInteractive();
            return 0;
        }

        if (!EnsurePhoenixClosed(exe, out bool wasClosed))
        {
            Console.Error.WriteLine("Patch not applied (Phoenix is still running).");
            return 1;
        }

        // Read again in case the file changed while Phoenix was closing.
        byte[] before = File.ReadAllBytes(exe);
        GateScan pre = GateScan.Run(before);
        if (pre.Error is not null || pre.Patched)
        {
            Console.Error.WriteLine("ERROR: " + (pre.Error ?? "the file changed state unexpectedly."));
            return 1;
        }
        string origSha = Sha256Hex(before);

        // Back up the original (always matches the binary being patched).
        File.Copy(exe, backup, overwrite: true);
        if (Sha256Hex(File.ReadAllBytes(backup)) != origSha)
        {
            Console.Error.WriteLine("ERROR: the backup does not match the original; not patching.");
            return 1;
        }

        // Apply: 74 rel -> 90 90 at the je position.
        int jeOff = pre.CheckOffset + 2;
        if (before[jeOff] != 0x74)
        {
            Console.Error.WriteLine($"ERROR: expected 74 at 0x{jeOff:X} but found {before[jeOff]:X2}.");
            return 1;
        }
        before[jeOff] = 0x90;
        before[jeOff + 1] = 0x90;

        // Write only the 2 bytes in place, preserving the file's attributes.
        using (FileStream fs = new(exe, FileMode.Open, FileAccess.Write, FileShare.None))
        {
            fs.Seek(jeOff, SeekOrigin.Begin);
            fs.Write(new byte[] { 0x90, 0x90 }, 0, 2);
            fs.Flush(true);
        }

        // Independent verification, reading back from disk.
        byte[] after = File.ReadAllBytes(exe);
        GateScan post = GateScan.Run(after);
        if (post.Error is not null || !post.Patched || post.CheckOffset != pre.CheckOffset)
        {
            Console.Error.WriteLine("ERROR: verification after patching failed; restoring backup...");
            try { File.Copy(backup, exe, overwrite: true); } catch { }
            return 1;
        }
        if (after.Length != before.Length)
        {
            Console.Error.WriteLine("ERROR: the file size changed; restoring backup...");
            try { File.Copy(backup, exe, overwrite: true); } catch { }
            return 1;
        }

        string newSha = Sha256Hex(after);
        Console.WriteLine();
        Console.WriteLine($"Patch applied     : 74 {pre.RelByte:X2} -> 90 90 at offset 0x{jeOff:X} (RVA 0x{pre.CheckRva:X})");
        Console.WriteLine($"Original SHA256   : {origSha}");
        Console.WriteLine($"Patched SHA256    : {newSha}");
        Console.WriteLine($"Backup            : {backup}");

        bool launcherSet = false;
        if (!noLauncher && isVersionedDir)
        {
            if (SetLauncherDistribution(launcherRoot, "phoenix", out string? le))
            {
                Console.WriteLine("Launcher          : distribution = \"phoenix\" in launcher_settings.toml");
                launcherSet = true;
            }
            else
                Console.WriteLine("Launcher warning  : " + le);
        }

        Console.WriteLine();
        Console.WriteLine("DONE. The \"No Access\" gate is gone: just open Discord Phoenix.");
        Console.WriteLine("To revert: DiscordPhoenixPatcher.exe --revert");

        if (wasClosed)
            MaybeRelaunch(true, launcherRoot, rootLauncher, exe, "Phoenix", noOpen);
        else
            OfferSwitchOrOpen(launcherRoot, rootLauncher, exe, rootDir, launcherSet, noOpen);
        PauseIfInteractive();
        return 0;
    }

    // ------------------------------------------------------------------ gate logic

    private sealed record GateScan(bool Patched, int CheckOffset, byte RelByte, uint CheckRva, string? Error)
    {
        public static GateScan Run(byte[] data)
        {
            PeInfo? pe = PeInfo.TryParse(data);
            if (pe is null)
                return new GateScan(false, 0, 0, 0, "The file is not a valid PE (not a Windows .exe).");

            byte[] key = Encoding.ASCII.GetBytes(ExperimentKey);
            var keyRvas = new HashSet<uint>();
            int kpos = 0;
            while (true)
            {
                int idx = data.AsSpan(kpos).IndexOf(key);
                if (idx < 0) break;
                idx += kpos;
                uint? rva = pe.OffsetToRva(idx);
                if (rva is not null) keyRvas.Add(rva.Value);
                kpos = idx + 1;
            }
            if (keyRvas.Count == 0)
                return new GateScan(false, 0, 0, 0, $"Experiment string \"{ExperimentKey}\" not found in the binary.");

            // Find `lea r8, [rip+disp32]` (4C 8D 05 disp32) pointing to the key.
            var leaOffsets = new List<int>();
            for (int i = 0; i + 7 <= data.Length; i++)
            {
                if (data[i] != 0x4C || data[i + 1] != 0x8D || data[i + 2] != 0x05) continue;
                uint? rva = pe.OffsetToRva(i);
                if (rva is null) continue;
                int disp = BitConverter.ToInt32(data, i + 3);
                long target = (long)rva.Value + 7 + disp;
                if (target >= 0 && target <= uint.MaxValue && keyRvas.Contains((uint)target))
                    leaOffsets.Add(i);
            }
            if (leaOffsets.Count == 0)
                return new GateScan(false, 0, 0, 0, "The experiment string exists but no LEA instruction references it.");

            var found = new List<(int jeOff, byte rel, bool patched, int leaOff)>();
            foreach (int lea in leaOffsets)
            {
                for (int p = Math.Max(0, lea - 64); p < lea; p++)
                {
                    if (p + 16 > data.Length) break;
                    if (data[p] != 0x84 || data[p + 1] != 0xC0) continue;
                    bool orig = data[p + 2] == 0x74;
                    bool nop = data[p + 2] == 0x90 && data[p + 3] == 0x90;
                    if (!orig && !nop) continue;
                    if (data[p + 4] != 0xC6) continue;
                    byte m1 = data[p + 5];
                    if ((m1 & 0xC7) != 0x06 || data[p + 6] != 0x02) continue;           // mov byte [rsi], 2
                    if (data[p + 7] != 0x48 || data[p + 8] != 0xC7) continue;
                    byte m2 = data[p + 9];
                    if ((m2 & 0xF8) != 0x40 || (m2 & 0x07) != (m1 & 0x07)) continue;     // mov qword [rsi+8], 0
                    if (data[p + 10] != 0x08 || data[p + 11] != 0 || data[p + 12] != 0 || data[p + 13] != 0 || data[p + 14] != 0) continue;
                    if (data[p + 15] != 0xE9) continue;                                  // jmp

                    if (orig)
                    {
                        byte rel = data[p + 3];
                        if (p + 4 + rel != lea) continue;                                // the je lands exactly on the lea
                        found.Add((p + 2, rel, false, lea));
                    }
                    else
                    {
                        if (lea - (p + 2) - 2 is < 0 or > 0x7F) continue;                // sane rel8
                        found.Add((p + 2, (byte)(lea - (p + 2) - 2), true, lea));
                    }
                }
            }

            found = found.Distinct().ToList();
            if (found.Count == 0)
                return new GateScan(false, 0, 0, 0, "Pattern test al,al; je; mov byte [rX],2 ... not found near the experiment key.");
            if (found.Count > 1)
            {
                // With several matches, prefer the unpatched one; if still ambiguous, abort.
                var unpatched = found.Where(f => !f.patched).ToList();
                if (unpatched.Count == 1) found = unpatched;
                else
                    return new GateScan(false, 0, 0, 0,
                        $"Ambiguous pattern: {found.Count} matches at offsets " +
                        string.Join(", ", found.Select(f => "0x" + (f.jeOff - 2).ToString("X"))));
            }

            var c = found[0];
            uint? rva2 = pe.OffsetToRva(c.jeOff);
            return new GateScan(c.patched, c.jeOff - 2, c.rel, rva2 ?? 0, null);
        }
    }

    private sealed class PeInfo
    {
        private readonly record struct Section(string Name, uint VirtualAddress, uint VirtualSize, uint RawPtr, uint RawSize);
        private readonly List<Section> _sections = new();
        private readonly int _size;

        private PeInfo(int size) => _size = size;

        public static PeInfo? TryParse(byte[] d)
        {
            if (d.Length < 0x40 || d[0] != (byte)'M' || d[1] != (byte)'Z') return null;
            int pe = BitConverter.ToInt32(d, 0x3C);
            if (pe < 0 || pe + 24 > d.Length) return null;
            if (d[pe] != (byte)'P' || d[pe + 1] != (byte)'E' || d[pe + 2] != 0 || d[pe + 3] != 0) return null;
            int nsec = BitConverter.ToUInt16(d, pe + 6);
            int optSize = BitConverter.ToUInt16(d, pe + 20);
            int so = pe + 24 + optSize;
            if (so < 0 || so + nsec * 40 > d.Length) return null;

            var info = new PeInfo(d.Length);
            for (int i = 0; i < nsec; i++)
            {
                int o = so + i * 40;
                string name = Encoding.ASCII.GetString(d, o, 8).TrimEnd('\0');
                uint vsz = BitConverter.ToUInt32(d, o + 8);
                uint va = BitConverter.ToUInt32(d, o + 12);
                uint rsz = BitConverter.ToUInt32(d, o + 16);
                uint rptr = BitConverter.ToUInt32(d, o + 20);
                info._sections.Add(new Section(name, va, vsz, rptr, rsz));
            }
            return info;
        }

        public uint? OffsetToRva(long off)
        {
            foreach (Section s in _sections)
            {
                if (off >= s.RawPtr && off < (long)s.RawPtr + s.RawSize)
                {
                    uint rva = (uint)(off - s.RawPtr) + s.VirtualAddress;
                    if (rva < _size + 0x1000000) return rva;
                }
            }
            return null;
        }
    }

    // ------------------------------------------------------------------ locate installation

    private static string? FindPhoenixExe(string? hint, out string? error)
    {
        error = null;
        if (!string.IsNullOrWhiteSpace(hint))
        {
            string h = Environment.ExpandEnvironmentVariables(hint.Trim().Trim('"'));
            if (File.Exists(h))
            {
                string? dir = Path.GetDirectoryName(Path.GetFullPath(h));
                if (dir is null || !File.Exists(h))
                {
                    error = "Invalid file path.";
                    return null;
                }
                return Path.GetFullPath(h);
            }
            if (Directory.Exists(h))
            {
                string direct = Path.Combine(h, "Discord.exe");
                if (File.Exists(direct)) return Path.GetFullPath(direct);
                var cands = VersionedPhoenixDirs(h);
                if (cands.Count > 0) return cands[0].exe;
                error = $"Discord.exe not found in \"{h}\".";
                return null;
            }
            error = $"The given path does not exist: \"{h}\".";
            return null;
        }

        string root = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Discord");
        if (!Directory.Exists(root))
        {
            error = $"\"{root}\" does not exist. Is Discord Phoenix installed?";
            return null;
        }
        var list = VersionedPhoenixDirs(root);
        if (list.Count == 0)
        {
            error = $"No phoenix-* folders containing Discord.exe inside \"{root}\".";
            return null;
        }
        return list[0].exe;
    }

    private static List<(Version ver, string exe)> VersionedPhoenixDirs(string root)
    {
        var result = new List<(Version, string)>();
        IEnumerable<string> dirs;
        try { dirs = Directory.EnumerateDirectories(root, "phoenix-*"); }
        catch { return result; }
        foreach (string dir in dirs)
        {
            string name = Path.GetFileName(dir);
            string suffix = name["phoenix-".Length..];
            if (!Version.TryParse(suffix, out Version? v)) continue;
            string exe = Path.Combine(dir, "Discord.exe");
            if (!File.Exists(exe)) continue;
            result.Add((v, Path.GetFullPath(exe)));
        }
        result.Sort((a, b) => b.Item1.CompareTo(a.Item1));
        return result;
    }

    // ------------------------------------------------------------------ running processes

    /// <summary>
    /// Closes Phoenix if running (only processes whose executable is in the Phoenix folder).
    /// Returns false if the user chooses not to close it; <paramref name="closedAny"/> tells whether any was closed.
    /// </summary>
    private static bool EnsurePhoenixClosed(string exe, out bool closedAny)
    {
        closedAny = false;
        List<Process> running = FindRunningPhoenix(exe);
        if (running.Count == 0) return true;
        closedAny = true;

        Console.WriteLine();
        Console.WriteLine("Phoenix is running and must be closed to modify Discord.exe.");
        if (!Confirm("Close it now? [Y/N] (Enter = Y): ", true))
        {
            Console.WriteLine("Close it manually and run the patcher again.");
            return false;
        }

        foreach (Process p in running)
        {
            try
            {
                p.CloseMainWindow();
            }
            catch { }
            try
            {
                if (!p.WaitForExit(3000)) p.Kill(true);
                p.WaitForExit(5000);
            }
            catch { }
        }
        // Allow some time for helper processes and file locks.
        Thread.Sleep(1200);

        // Retry: force-kill anything still alive.
        foreach (Process p in FindRunningPhoenix(exe))
        {
            try
            {
                if (!p.HasExited)
                {
                    p.Kill(true);
                    p.WaitForExit(5000);
                }
            }
            catch { }
        }
        return true;
    }

    /// <summary>Discord.exe processes whose executable is inside the Phoenix folder.</summary>
    private static List<Process> FindRunningPhoenix(string exe)
    {
        string dir = Path.GetDirectoryName(exe)!;
        var list = new List<Process>();
        foreach (Process p in Process.GetProcessesByName("Discord"))
        {
            try
            {
                string? path = p.MainModule?.FileName;
                if (path is not null && path.StartsWith(dir, StringComparison.OrdinalIgnoreCase))
                    list.Add(p);
            }
            catch { /* protected or foreign process */ }
        }
        return list;
    }

    /// <summary>Processes of the old Electron client: &lt;root&gt;\app-x.y.z\Discord.exe.</summary>
    private static List<Process> FindElectronProcesses(string rootDir)
    {
        string root = Path.GetFullPath(rootDir);
        var list = new List<Process>();
        foreach (Process p in Process.GetProcessesByName("Discord"))
        {
            try
            {
                string? path = p.MainModule?.FileName;
                if (path is null) continue;
                string full = Path.GetFullPath(path);
                string dir = Path.GetDirectoryName(full) ?? "";
                string parent = Path.GetDirectoryName(dir) ?? "";
                if (string.Equals(parent, root, StringComparison.OrdinalIgnoreCase) &&
                    Path.GetFileName(dir).StartsWith("app-", StringComparison.OrdinalIgnoreCase))
                    list.Add(p);
            }
            catch { /* protected or foreign process */ }
        }
        return list;
    }

    private static void CloseProcesses(List<Process> procs)
    {
        foreach (Process p in procs)
        {
            try { p.CloseMainWindow(); } catch { }
        }
        foreach (Process p in procs)
        {
            try
            {
                if (!p.WaitForExit(3000)) p.Kill(true);
                p.WaitForExit(5000);
            }
            catch { }
        }
        Thread.Sleep(800);
        // Force-kill any survivors.
        foreach (Process p in procs)
        {
            try
            {
                if (!p.HasExited)
                {
                    p.Kill(true);
                    p.WaitForExit(5000);
                }
            }
            catch { }
        }
    }

    private static void MaybeRelaunch(bool didClose, string launcherRoot, string rootLauncher, string exe, string label, bool noOpen)
    {
        if (!didClose) return;
        Console.WriteLine();
        if (noOpen) return;
        if (!Confirm($"Open {label} now? [Y/N] (Enter = Y): ", true)) return;
        StartDiscord(launcherRoot, rootLauncher, exe);
    }

    /// <summary>
    /// When Phoenix was not running: if Electron is running and the launcher is in Phoenix mode,
    /// offers to close Electron and open Phoenix; if nothing is running, offers to open Phoenix.
    /// </summary>
    private static void OfferSwitchOrOpen(string launcherRoot, string rootLauncher, string exe, string rootDir, bool launcherSet, bool noOpen)
    {
        if (noOpen) return;
        Console.WriteLine();
        List<Process> electron = launcherSet ? FindElectronProcesses(rootDir) : new List<Process>();
        if (electron.Count > 0)
        {
            Console.WriteLine("Discord (Electron) is running.");
            if (Confirm("Close it and switch to Phoenix now? [Y/N] (Enter = Y): ", true))
            {
                CloseProcesses(electron);
                Thread.Sleep(1000);
                StartDiscord(launcherRoot, rootLauncher, exe);
            }
            else
            {
                Console.WriteLine("When you want to use Phoenix: close Electron and open Discord as usual.");
            }
            return;
        }
        if (FindRunningPhoenix(exe).Count == 0)
        {
            if (Confirm("Open Phoenix now? [Y/N] (Enter = Y): ", true))
                StartDiscord(launcherRoot, rootLauncher, exe);
        }
    }

    private static void StartDiscord(string launcherRoot, string rootLauncher, string exe)
    {
        string startExe = exe;
        string? workDir = Path.GetDirectoryName(exe);
        bool launcherOk = false;
        try
        {
            // In normal installs, the root launcher starts Phoenix (or Electron) according to launcher_settings.toml.
            if (File.Exists(rootLauncher) &&
                !string.Equals(Path.GetFullPath(rootLauncher), Path.GetFullPath(exe), StringComparison.OrdinalIgnoreCase) &&
                string.Equals(Path.GetDirectoryName(Path.GetFullPath(rootLauncher)), Path.GetFullPath(launcherRoot), StringComparison.OrdinalIgnoreCase))
            {
                string settings = Path.Combine(launcherRoot, LauncherSettingsFile);
                if (File.Exists(settings))
                {
                    startExe = rootLauncher;
                    workDir = launcherRoot;
                    launcherOk = true;
                }
            }
        }
        catch { launcherOk = false; }

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = startExe,
                WorkingDirectory = workDir ?? launcherRoot,
                UseShellExecute = true,
            });
            Console.WriteLine(launcherOk ? $"Started the Discord launcher ({startExe})." : $"Started: {startExe}");
        }
        catch (Exception e)
        {
            Console.WriteLine($"Could not open it automatically: {e.Message}. Open it manually.");
        }
    }

    // ------------------------------------------------------------------ launcher_settings.toml

    private static string DescribeLauncher(string path)
    {
        try
        {
            string text = File.ReadAllText(path);
            Match m = Regex.Match(text, @"(?m)^\s*distribution\s*=\s*""([^""]*)""");
            return m.Success ? $"distribution = \"{m.Groups[1].Value}\"" : "no distribution key";
        }
        catch (Exception e)
        {
            return "unreadable (" + e.Message + ")";
        }
    }

    /// <summary>Writes/updates the root `distribution` key in launcher_settings.toml, preserving the rest.</summary>
    private static bool SetLauncherDistribution(string rootDir, string value, out string? error)
    {
        error = null;
        try
        {
            string path = Path.Combine(rootDir, LauncherSettingsFile);
            string newLine = $"distribution = \"{value}\"";
            string text = File.Exists(path) ? File.ReadAllText(path) : "";
            string[] lines = text.Length == 0 ? Array.Empty<string>() : text.Split('\n');

            bool replaced = false;
            int firstTable = lines.Length;
            for (int i = 0; i < lines.Length; i++)
            {
                string trimmed = lines[i].Trim();
                if (trimmed.StartsWith('['))
                {
                    firstTable = i;
                    break;
                }
            }
            for (int i = 0; i < firstTable; i++)
            {
                string line = lines[i].TrimEnd('\r');
                Match m = Regex.Match(line, @"^(\s*)distribution\s*=");
                if (m.Success)
                {
                    string ending = lines[i].EndsWith('\r') ? "\r" : "";
                    lines[i] = m.Groups[1].Value + newLine + ending;
                    replaced = true;
                    break;
                }
            }

            string result;
            if (replaced)
            {
                result = string.Join('\n', lines);
            }
            else if (text.Length == 0)
            {
                result = newLine + "\n";
            }
            else
            {
                result = newLine + "\n" + text;
            }

            File.WriteAllText(path, result, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            return true;
        }
        catch (Exception e)
        {
            error = e.Message;
            return false;
        }
    }

    // ------------------------------------------------------------------ utilities

    private static string Sha256Hex(byte[] data) => Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    private static bool Confirm(string prompt, bool defaultYes)
    {
        if (Console.IsInputRedirected) return defaultYes;
        Console.Write(prompt);
        string? s = Console.ReadLine();
        if (s is null) return defaultYes;
        s = s.Trim().ToLowerInvariant();
        if (s.Length == 0) return defaultYes;
        return s[0] is 's' or 'y' or 'j';
    }

    private static void PauseIfInteractive()
    {
        if (Console.IsInputRedirected) return;
        Console.WriteLine();
        Console.Write("Press Enter to exit...");
        Console.ReadLine();
    }

    private static void PrintHelp()
    {
        Console.WriteLine("Discord Phoenix Patcher — unlocks Discord Phoenix (gate 2026-11-phoenix-app-access)");
        Console.WriteLine();
        Console.WriteLine("Usage: DiscordPhoenixPatcher.exe [options] [path to Discord.exe or Phoenix folder]");
        Console.WriteLine();
        Console.WriteLine("No options: finds Phoenix, makes a backup (Discord.exe.orig-gate), applies the patch");
        Console.WriteLine("            (74 10 -> 90 90 on the access check's je) and sets the launcher");
        Console.WriteLine("            to Phoenix mode (distribution = \"phoenix\").");
        Console.WriteLine();
        Console.WriteLine("Options:");
        Console.WriteLine("  --check, -c         Only show the current status (changes nothing).");
        Console.WriteLine("  --revert, -r        Undo the patch (restore the original and distribution = \"app\").");
        Console.WriteLine("  --path <path>, -p   Path to Discord.exe or the Phoenix folder.");
        Console.WriteLine("  --no-launcher       Leave launcher_settings.toml untouched.");
        Console.WriteLine("  --no-open           Don't open Discord afterwards or offer to close the Electron client.");
        Console.WriteLine("  --help, -h          Show this help.");
        Console.WriteLine();
        Console.WriteLine("You can also drag Discord.exe (or the phoenix-x.y.z folder) onto this .exe.");
    }
}
