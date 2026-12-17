"""Minimal valid PNG carrier builders for tests and vector generation.

Uses only Python standard-library modules (`binascii`, `struct`, `zlib`).
"""

from __future__ import annotations

import binascii
import struct
import zlib

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

_PNG_COLOR_CHANNELS = {
    0: 1,  # grayscale
    2: 3,  # RGB
    3: 1,  # indexed palette
    4: 2,  # grayscale + alpha
    6: 4,  # RGBA
}


def png_chunk(chunk_type: bytes, data: bytes = b"") -> bytes:
    """Build a single PNG chunk with big-endian length, type, payload, and CRC-32."""
    if len(chunk_type) != 4:
        raise ValueError("PNG chunk type must be exactly 4 bytes")
    crc = binascii.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def make_ihdr(
    width: int = 1,
    height: int = 1,
    *,
    bit_depth: int = 8,
    color_type: int = 2,
    compression: int = 0,
    filter_method: int = 0,
    interlace: int = 0,
) -> bytes:
    """Build the 13-byte IHDR payload."""
    return struct.pack(
        ">IIBBBBB",
        width,
        height,
        bit_depth,
        color_type,
        compression,
        filter_method,
        interlace,
    )


def make_idat_payload(
    width: int = 1,
    height: int = 1,
    *,
    bit_depth: int = 8,
    color_type: int = 2,
) -> bytes:
    """Build a valid zlib-compressed scanline payload for the given dimensions."""
    channels = _PNG_COLOR_CHANNELS.get(color_type, 3)
    bits_per_pixel = channels * bit_depth
    row_bytes = (width * bits_per_pixel + 7) // 8
    raw = (b"\x00" + (b"\x00" * row_bytes)) * height
    return zlib.compress(raw)


def make_png(
    width: int = 1,
    height: int = 1,
    *,
    bit_depth: int = 8,
    color_type: int = 2,
    compression: int = 0,
    filter_method: int = 0,
    interlace: int = 0,
    signature: bytes = PNG_SIGNATURE,
    ihdr_data: bytes | None = None,
    ihdr_first: bool = True,
    idat_chunks: list[bytes] | None = None,
    extra_before_idat: list[tuple[bytes, bytes]] | None = None,
    extra_after_idat: list[tuple[bytes, bytes]] | None = None,
    include_iend: bool = True,
    after_iend_chunks: list[tuple[bytes, bytes]] | None = None,
    trailing: bytes = b"",
) -> bytes:
    """Build a minimal PNG byte sequence with optional structural overrides for tests."""
    ihdr = ihdr_data if ihdr_data is not None else make_ihdr(
        width,
        height,
        bit_depth=bit_depth,
        color_type=color_type,
        compression=compression,
        filter_method=filter_method,
        interlace=interlace,
    )

    parts: list[bytes] = [signature]
    if ihdr_first:
        parts.append(png_chunk(b"IHDR", ihdr))

    for ctype, cdata in extra_before_idat or []:
        parts.append(png_chunk(ctype, cdata))

    if not ihdr_first:
        parts.append(png_chunk(b"IHDR", ihdr))

    if idat_chunks is None:
        idat_chunks = [make_idat_payload(width, height, bit_depth=bit_depth, color_type=color_type)]
    for idat in idat_chunks:
        parts.append(png_chunk(b"IDAT", idat))

    for ctype, cdata in extra_after_idat or []:
        parts.append(png_chunk(ctype, cdata))

    if include_iend:
        parts.append(png_chunk(b"IEND", b""))

    for ctype, cdata in after_iend_chunks or []:
        parts.append(png_chunk(ctype, cdata))

    if trailing:
        parts.append(trailing)

    return b"".join(parts)
