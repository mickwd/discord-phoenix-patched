"""Synthetic binary blobs for the Phoenix gate scanner tests."""

KEY = b"2026-11-phoenix-app-access\x00"


def make_blob(pattern_off=0x1000, key_off=0x2000, reg=3, lea=b"\x4c\x8d\x05",
              rel=0x10, patch=False):
    """Build a fake binary containing the gate pattern and a lea to the key.

    Layout (file-offset space, no ELF):
      pattern at pattern_off: 84 c0 74 <rel> c6 <reg> 02 48 c7 <reg> 08 00 00 00 00 e9 <disp32>
      lea at pattern_off + 0x14 (fixed; only rel=0x10 makes the je land on it)
      key string at key_off
    """
    lea_off = pattern_off + 0x14
    size = max(key_off + len(KEY), lea_off + 7) + 0x100
    buf = bytearray(size)

    modrm = reg  # mod=00, rm=reg
    if patch:
        buf[pattern_off:pattern_off + 4] = bytes([0x84, 0xC0, 0x90, 0x90])
    else:
        buf[pattern_off:pattern_off + 4] = bytes([0x84, 0xC0, 0x74, rel])
    buf[pattern_off + 4:pattern_off + 7] = bytes([0xC6, modrm, 0x02])
    buf[pattern_off + 7:pattern_off + 15] = bytes([0x48, 0xC7, 0x40 | modrm, 0x08, 0, 0, 0, 0])
    buf[pattern_off + 15:pattern_off + 20] = b"\xE9" + (0x1234).to_bytes(4, "little", signed=True)

    disp = key_off - (lea_off + 7)
    buf[lea_off:lea_off + 3] = lea
    buf[lea_off + 3:lea_off + 7] = disp.to_bytes(4, "little", signed=True)

    buf[key_off:key_off + len(KEY)] = KEY
    return bytes(buf)