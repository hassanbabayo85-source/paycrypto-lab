#!/usr/bin/env python3
"""Generate the PWA icons with the standard library only (no image tools needed).

Design: dark #0b0f14 background, accent #4cc2ff ring with a centre dot.
Run from the repository root: python3 tools/make_icons.py
"""
import struct
import zlib
from pathlib import Path

BG = (0x0B, 0x0F, 0x14)
FG = (0x4C, 0xC2, 0xFF)
SUB = 3  # 3x3 sub-samples per pixel for smooth edges


def inside(x, y, r_out, r_in, r_dot):
    d2 = (x - 0.5) ** 2 + (y - 0.5) ** 2
    return (r_in * r_in <= d2 <= r_out * r_out) or d2 <= r_dot * r_dot


def render(size, r_out, r_in, r_dot):
    rows = bytearray()
    for py in range(size):
        rows.append(0)  # PNG filter type 0 (None)
        for px in range(size):
            hits = 0
            for sy in range(SUB):
                for sx in range(SUB):
                    x = (px + (sx + 0.5) / SUB) / size
                    y = (py + (sy + 0.5) / SUB) / size
                    if inside(x, y, r_out, r_in, r_dot):
                        hits += 1
            a = hits / (SUB * SUB)
            for c in range(3):
                rows.append(round(BG[c] + (FG[c] - BG[c]) * a))
    return bytes(rows)


def chunk(tag, data):
    body = tag + data
    crc = zlib.crc32(body) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + body + struct.pack(">I", crc)


def write_png(path, size, raw):
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)  # 8-bit RGB
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )
    path.write_bytes(png)
    print(f"wrote {path} ({size}x{size}, {len(png)} bytes)")


def main():
    out = Path("public/icons")
    out.mkdir(parents=True, exist_ok=True)
    # (file name, size, (outer radius, inner radius, dot radius) as fractions of the size)
    specs = [
        ("icon-192.png", 192, (0.38, 0.29, 0.13)),
        ("icon-512.png", 512, (0.38, 0.29, 0.13)),
        ("icon-maskable-512.png", 512, (0.30, 0.22, 0.10)),
        ("apple-touch-icon.png", 180, (0.38, 0.29, 0.13)),
    ]
    for name, size, (r_out, r_in, r_dot) in specs:
        write_png(out / name, size, render(size, r_out, r_in, r_dot))


if __name__ == "__main__":
    main()
