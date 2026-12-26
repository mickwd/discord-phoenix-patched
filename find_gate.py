"""Locate the Phoenix access-gate check in Discord.exe.

Usage: python -I find_gate.py <path-to-Discord.exe>
Read-only: reports candidate offsets, changes nothing.
"""
import struct
import sys

EXE = sys.argv[1]
KEY = b"2026-11-phoenix-app-access"

data = open(EXE, "rb").read()
print("size:", len(data))

# --- PE sections -> RVA mapping ---
pe = data.find(b"PE\0\0")
nsec = struct.unpack_from("<H", data, pe + 6)[0]
opt_size = struct.unpack_from("<H", data, pe + 20)[0]
opt = pe + 24
magic = struct.unpack_from("<H", data, opt)[0]
print("PE offset %#x magic %#x sections %d" % (pe, magic, nsec))
secs = []
so = opt + opt_size
for i in range(nsec):
    name, vsz, va, rsz, rptr = struct.unpack_from("<8sIIII", data, so + i * 40)
    secs.append((name.rstrip(b"\0").decode(errors="replace"), va, vsz, rptr, rsz))
    print("  sec %-8s va=%#010x vsz=%#x raw=%#010x rsz=%#x" % (name.rstrip(b"\0").decode(errors="replace"), va, vsz, rptr, rsz))

def rva_to_off(rva):
    for _, va, vsz, rptr, rsz in secs:
        if va <= rva < va + max(vsz, rsz):
            return rptr + (rva - va)
    return None

def off_to_rva(off):
    for _, va, vsz, rptr, rsz in secs:
        if rptr <= off < rptr + rsz:
            return va + (off - rptr)
    return None

# --- the experiment key string ---
pos = []
start = 0
while True:
    i = data.find(KEY, start)
    if i < 0:
        break
    pos.append(i)
    start = i + 1
print("\nkey string at file offsets:", [hex(p) for p in pos])
for p in pos:
    print("  off %#x -> rva %#x" % (p, off_to_rva(p) or 0))

# --- byte pattern: test al,al; je +0x10; mov byte [reg],2; mov qword [reg+8],0; jmp ---
# 84 c0 74 10 c6 06 02 48 c7 46 08 00 00 00 00 e9 (rsi variant from the post)
# generalised: 84 c0 74 ?? c6 0X 02 48 c7 4X 08 00 00 00 00 e9
import re
pat = re.compile(rb"\x84\xc0\x74(.)\xc6(.)\x02\x48\xc7(.)\x08\x00\x00\x00\x00\xe9", re.S)
print("\npattern hits (test al,al; je; mov byte [rX],2; ...):")
key_rvas = {off_to_rva(p) for p in pos}
for m in pat.finditer(data):
    off = m.start()
    je_rel = m.group(1)[0]
    modrm1, modrm2 = m.group(2)[0], m.group(3)[0]
    r1 = modrm1 & 7
    r2 = modrm2 & 7
    rva = off_to_rva(off)
    print("  off %#x rva %#x  je_rel=%#x bytes=%s  regs r1=%d r2=%d%s" % (
        off, rva or 0, je_rel, m.group(0).hex(" "), r1, r2,
        "  [rsi/rsi]" if (r1 == 6 and r2 == 6) else ""))

# --- find lea r8,[rip+disp32] (4c 8d 05) targeting the key string RVA ---
print("\nlea r8,[rip+disp32] references to the key string:")
for m in re.finditer(rb"\x4c\x8d\x05(....)", data, re.S):
    off = m.start()
    disp = struct.unpack("<i", m.group(1))[0]
    rva = off_to_rva(off)
    if rva is None:
        continue
    target = rva + 7 + disp
    if target in key_rvas:
        print("  lea at file off %#x rva %#x -> key rva %#x" % (off, rva, target))
        print("  context (off %#x..%#x): %s" % (off - 32, off + 48, data[off - 32: off + 48].hex(" ")))
