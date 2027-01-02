# Discord Phoenix Patcher

A Windows x64 tool that removes the **"No Access — This client is only available for select users."** screen from Discord Phoenix. It changes 2 bytes in `Discord.exe`, backs up the original, and can be undone.

> **Linux?** See [`linux/discord_phoenix_patcher.py`](linux/discord_phoenix_patcher.py) for the port to the Linux build of Phoenix (Python 3, no dependencies). It patches `bin/discord-phoenix` (ELF x86-64) instead of `Discord.exe` and keeps the same options and behaviour.

**[⬇ Download the latest version](../../releases/latest)** · Open source · [Verify the `.exe` yourself](#why-trust-the-exe)

> [!WARNING]
> Unofficial project, not affiliated with Discord. Modifying the client may violate Discord's Terms of Service and lead to action against your account. Changing the executable also invalidates its digital signature, so antivirus software may flag it. Use at your own risk.

## Usage

Requirements: Windows 10/11 x64 with Discord Phoenix already installed. You don't need to install .NET.

1. Download `DiscordPhoenixPatcher.exe` from [Releases](../../releases/latest).
2. Double-click it. It isn't signed, so Windows SmartScreen may show a warning.
3. If Phoenix is running, agree to close it so it can be modified.
4. When it finishes, agree to open Phoenix.

By default it uses the newest version found in `%LOCALAPPDATA%\Discord\phoenix-x.y.z\`. To choose another, drag its folder or its `Discord.exe` onto the patcher, or use `--path`.

**Run it again after every Phoenix update.**

### Options

| Option | Effect |
| --- | --- |
| `--check`, `-c` | Shows the current status without changing anything. |
| `--revert`, `-r` | Restores the executable and switches back to the Electron client (`distribution = "app"`). |
| `--path <path>`, `-p` | Path to `Discord.exe` or the Phoenix folder. |
| `--no-launcher` | Leaves `launcher_settings.toml` untouched. |
| `--no-open` | Doesn't open Discord afterwards or offer to close the Electron client. |
| `--help`, `-h` | Shows the help. |

```powershell
.\DiscordPhoenixPatcher.exe --check
.\DiscordPhoenixPatcher.exe --path "$env:LOCALAPPDATA\Discord\phoenix-2.0.102170"
.\DiscordPhoenixPatcher.exe --revert
```

If standard input is redirected (for example, in a script), every prompt is answered "yes", including the one to close Phoenix.

## Why trust the .exe

You don't have to take our word for it:

- **Read the code.** The whole patcher is in [`patcher/Program.cs`](patcher/Program.cs), with no third-party dependencies. It contains no networking code and doesn't access your token or messages.
- **Look before you touch.** `--check` shows the status without changing anything.
- **Check your download.** The SHA-256 of v1.0.0 is:

  ```text
  b8975b5cad3c4ac125532887806918b69fba0cce92a51c366f5fa65a9a4b86ff
  ```

  ```powershell
  Get-FileHash .\DiscordPhoenixPatcher.exe -Algorithm SHA256
  ```

- **Build it and compare.** With .NET SDK 11.0.101, the code in this repository produces an `.exe` that is byte-for-byte identical to v1.0.0. Other SDK versions may produce a different hash.

If you'd rather not use the published binary, [build it](#building) and use your own.

## How it works

The client checks the `2026-11-phoenix-app-access` experiment to decide whether to let you in. The patcher:

1. Finds the experiment string in the binary and the `lea r8` instruction that references it.
2. Locates the decision routine right before it, by pattern rather than by fixed offset:

   ```asm
   test al, al
   je   +0x10              ; 74 10  ->  90 90 (NOP)
   mov  byte [rsi], 2      ; 2 = allowed
   mov  qword [rsi+8], 0
   jmp  ...
   ```

3. Copies the original to `Discord.exe.orig-gate` and checks its SHA-256.
4. Replaces the `je` with two NOPs, so the result is always "allowed".
5. Reads the file back to verify the change; if that fails, it tries to restore the backup.
6. Sets `distribution = "phoenix"` in `%LOCALAPPDATA%\Discord\launcher_settings.toml`.

If the pattern is missing or ambiguous, it exits without changing anything. If the executable is already patched, it leaves it alone. The change is local only: no DLL injection, and nothing is modified on the server.

## Building

Requires the .NET 11 SDK. From the project root:

```powershell
dotnet publish patcher -c Release -o dist
```

This produces `dist\DiscordPhoenixPatcher.exe`, a single self-contained file.

## Analysis scripts

A manual alternative in Python 3, with no external dependencies:

```powershell
# Read-only: shows PE sections, pattern matches and references to the key
python -I find_gate.py <path\to\Discord.exe>

# Applies the patch at the given offset; close Phoenix first
python -I patch_gate.py <path\to\Discord.exe> <je_offset_in_hex>
```

`find_gate.py` shows the offset of `test al, al`. The `je` that `patch_gate.py` expects is **2 bytes later**: add `0x2`. These scripts don't change the launcher settings.

## Linux port

[`discord-phoenix-patcher`](discord-phoenix-patcher) is a Linux port of the patcher: one Python 3 script (stdlib only) that patches `bin/discord-phoenix` under `~/.config/discord/phoenix-<version>/`. Same behaviour as the Windows tool — backup (`discord-phoenix.orig-gate`, SHA-256 verified), revert, `distribution = "phoenix"` in `launcher_settings.toml`, closes running Phoenix before patching — and the same options:

```sh
./discord-phoenix-patcher --check     # status only, changes nothing
./discord-phoenix-patcher             # find, back up, patch, set launcher
./discord-phoenix-patcher --revert    # restore the original, distribution = "app"
./discord-phoenix-patcher --path ~/.config/discord/phoenix-2.0.102204
```

The gate pattern is the same, but the Linux decision routine uses `[rbx]`/`lea rdx` instead of Windows' `[rsi]`/`lea r8`; the script accepts both. Tests: `python3 -m unittest discover -s tests -v`.

## Project structure

```text
├── dist/
│   └── README.txt                  Quick instructions and reference hashes
├── patcher/                        C# source code
│   ├── DiscordPhoenixPatcher.csproj
│   └── Program.cs
├── discord-phoenix-patcher         Linux port (Python 3, stdlib only)
├── tests/                          Tests for the Linux port
├── find_gate.py                    Locates the check (read-only)
├── patch_gate.py                   Applies the patch manually
└── LICENSE
```

The `.exe` isn't in the repository: it's published in [Releases](../../releases/latest).

## Troubleshooting

- **Phoenix not found:** pass its location with `--path`. The patcher doesn't install Phoenix.
- **String or pattern not found:** that version probably changed the check, and the patcher needs updating.
- **"No Access" is back:** Phoenix was most likely updated; run the patcher again.

Reference SHA-256 hashes (build 2.0.102170) are in [`dist/README.txt`](dist/README.txt).

## License

[MIT](LICENSE).
