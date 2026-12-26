"""Patch the Phoenix access gate: NOP the `je` at the gate decision routine.

Usage: python -I patch_gate.py <path-to-Discord.exe> <je-file-offset-hex>
 - backs up to <exe>.orig-gate (never overwrites an existing backup)
 - verifies the expected code pattern around the offset before writing
 - replaces `74 10` with `90 90`
"""
import hashlib
import os
import shutil
import sys

exe = sys.argv[1]
je_off = int(sys.argv[2], 16)
bak = exe + ".orig-gate"

# Expected bytes at je_off-2 .. je_off+14:
#   84 c0          test al, al
#   74 10          je   +0x10          <-- patched to 90 90
#   c6 06 02       mov  byte [rsi], 2
#   48 c7 46 08 00 00 00 00  mov qword [rsi+8], 0
#   e9             jmp  ...
EXPECT = bytes.fromhex("84c07410c6060248c7460800000000e9")

def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()

orig_sha = sha(exe)
print("orig sha256:", orig_sha)

with open(exe, "rb") as f:
    f.seek(je_off - 2)
    got = f.read(len(EXPECT))
PATCHED = bytes.fromhex("84c0") + b"\x90\x90" + EXPECT[4:]
ORIGINAL = bytes.fromhex("84c0") + b"\x74\x10" + EXPECT[4:]

if got == PATCHED:
    print("already patched at %#x, nothing to do" % je_off)
elif got == ORIGINAL:
    if os.path.exists(bak):
        print("backup already exists, keeping it:", bak)
    else:
        shutil.copy2(exe, bak)
        print("backup created:", bak, "sha256:", sha(bak))
    assert sha(bak) == orig_sha, "backup hash mismatch"

    # In-place patch (r+b keeps the file in place, safe for large exe)
    with open(exe, "r+b") as f:
        f.seek(je_off)
        assert f.read(2) == b"\x74\x10"
        f.seek(je_off)
        f.write(b"\x90\x90")
        f.flush()
        os.fsync(f.fileno())
else:
    raise SystemExit("unexpected bytes at %#x: %s" % (je_off - 2, got.hex(" ")))
actual = PATCHED

with open(exe, "rb") as f:
    f.seek(je_off - 2)
    now = f.read(len(EXPECT))
assert now == actual, "patch verify failed: %s" % now.hex(" ")

new_sha = sha(exe)
print("patched sha256:", new_sha)
print("bytes @ %#x: %s -> %s" % (je_off, "74 10", now[2:4].hex(" ")))
