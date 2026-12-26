Discord Phoenix Patcher v1.0.0
==============================

Unlocks Discord Phoenix when it shows the "No Access — This client is only available for
select users." screen (gate of the 2026-11-phoenix-app-access experiment).

Unofficial project, not affiliated with Discord. Modifying the client may violate its
Terms of Service. Use at your own risk.

What it does
------------
1. Finds the Phoenix installation (%LOCALAPPDATA%\Discord\phoenix-x.y.z\Discord.exe).
2. Locates the gate routine by pattern (no fixed offsets):
   test al,al ; je +rel ; mov byte [rsi],2 ; mov qword [rsi+8],0 ; jmp
   right before the `lea r8` that references "2026-11-phoenix-app-access".
3. Backs up the original as Discord.exe.orig-gate (always the exact binary being patched).
4. Replaces the conditional jump `je` (74 10) with NOPs (90 90): the check always falls
   through to "result = 2 (ALLOWED)".
5. Switches the normal launcher to Phoenix: distribution = "phoenix" in
   %LOCALAPPDATA%\Discord\launcher_settings.toml.
6. If Discord (Electron) is running, offers to close it and open Phoenix.
   If Phoenix is running, asks to close it for patching and offers to reopen it.
7. Verifies by reading the file back. Running it again on a patched file is harmless.

No DLL injection or hooks: just 2 bytes in the official executable. Nothing on the server
is touched; it only bypasses the rollout gate in the client.

Usage
-----
- Double-click: finds Phoenix, patches it and offers to open it.
- Drag Discord.exe or the phoenix-x.y.z folder onto the .exe: uses that path.
- Options:
    --check, -c         Only show the current status (changes nothing).
    --revert, -r        Undo the patch (restore the original and distribution = "app").
    --path <path>, -p   Path to Discord.exe or the Phoenix folder.
    --no-launcher       Leave launcher_settings.toml untouched.
    --no-open           Don't open Discord afterwards or offer to close the Electron client.
    --help, -h          Show the help.

Verification (build 2.0.102170, Windows x64)
--------------------------------------------
je offset   : 0x108CAFCC (RVA 0x108CBBCC)   [varies by version; the patcher finds it]
Original    : 603a3b6a4b431b7249705f63b1ecaad4e4c4655caa3a886cdf420afd86270a10
Patched     : 3238f2c00fa33f9b1cb356b7f831aa7dbeb779508bdc4560ffccb51b44f425b2
Patcher exe : b8975b5cad3c4ac125532887806918b69fba0cce92a51c366f5fa65a9a4b86ff

Requirements: Windows 10/11 x64. The .exe is self-contained (no .NET install needed).
Note: run the patcher again after each Phoenix update. The .orig-gate backup lets you
revert at any time.
