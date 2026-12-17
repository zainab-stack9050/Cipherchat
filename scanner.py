"""Read-only structural scanner for PNG stego carriers.

# SECURITY: This module is a strict content-validation gate, not an antivirus.
# It inspects headers, chunk lengths, CRCs, and ordering without ever inflating,
# decoding, or modifying pixel/sample data, and fails closed on any parse error.
"""

from __future__ import annotations

import binascii
import struct
from typing import Any

from config import Config

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_ALLOWED_CHUNKS = frozenset(
    {"IHDR", "PLTE", "IDAT", "IEND", "tRNS", "sRGB", "gAMA", "cHRM", "pHYs", "sBIT"}
)
PNG_ANIMATED_CHUNKS = frozenset({"acTL", "fcTL", "fdAT"})
PNG_VALID_COLOR_DEPTHS: dict[int, frozenset[int]] = {
    0: frozenset({1, 2, 4, 8, 16}),
    2: frozenset({8, 16}),
    3: frozenset({1, 2, 4, 8}),
    4: frozenset({8, 16}),
    6: frozenset({8, 16}),
}
PNG_COLOR_CHANNELS: dict[int, int] = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
MAX_RAW_IMAGE_BYTES = 64 * 1024 * 1024  # 64 MiB arithmetic decompression-bomb cap



def _add_code(codes: list[str], code: str) -> None:
    if code not in codes:
        codes.append(code)


def _is_ascii_letters(raw: bytes) -> bool:
    return len(raw) == 4 and all((65 <= b <= 90) or (97 <= b <= 122) for b in raw)


def _is_printable_ascii_fourcc(raw: bytes) -> bool:
    return len(raw) == 4 and all(32 <= b <= 126 for b in raw)


def _result(codes: list[str]) -> dict[str, Any]:
    return {"verdict": "blocked" if codes else "clean", "codes": codes}


def scan_png(
    data: bytes | bytearray | memoryview,
    *,
    max_dim: int | None = None,
    max_pixels: int | None = None,
) -> dict[str, Any]:
    """Validate PNG container structure, CRCs, chunk order, and IHDR limits.

    Never inflates IDAT streams or decodes pixel data.
    """
    codes: list[str] = []
    try:
        if isinstance(data, memoryview):
            mv = data
        elif isinstance(data, (bytes, bytearray)):
            mv = memoryview(data)
        else:
            return _result(["png_bad_signature"])

        total_len = len(mv)
        if total_len < 8 or mv[:8].tobytes() != PNG_SIGNATURE:
            return _result(["png_bad_signature"])

        dim_cap = Config.SCAN_MAX_IMAGE_DIM if max_dim is None else max_dim
        pixel_cap = Config.SCAN_MAX_IMAGE_PIXELS if max_pixels is None else max_pixels

        offset = 8
        chunk_index = 0
        seen_ihdr = False
        seen_idat = False
        in_idat = False
        ended_idat = False
        seen_iend = False

        while offset < total_len:
            if seen_iend:
                # Distinguish a valid PNG chunk placed after IEND (png_chunk_order)
                # from raw non-chunk trailing bytes such as an appended archive.
                if total_len - offset >= 12:
                    trail_len = struct.unpack_from(">I", mv, offset)[0]
                    trail_type = mv[offset + 4 : offset + 8].tobytes()
                    if (
                        trail_len <= total_len - offset - 12
                        and _is_ascii_letters(trail_type)
                        and (
                            binascii.crc32(mv[offset + 4 : offset + 8 + trail_len]) & 0xFFFFFFFF
                        )
                        == struct.unpack_from(">I", mv, offset + 8 + trail_len)[0]
                    ):
                        _add_code(codes, "png_chunk_order")
                        offset += 12 + trail_len
                        continue
                _add_code(codes, "png_trailing_data")
                break

            if total_len - offset < 12:
                _add_code(codes, "png_truncated")
                break

            chunk_len = struct.unpack_from(">I", mv, offset)[0]
            # SECURITY: compare length against remaining bytes before reading or slicing
            # so a huge declared length (near 2^32) never triggers an allocation.
            if chunk_len > total_len - offset - 12:
                _add_code(codes, "png_truncated")
                break

            chunk_type_bytes = mv[offset + 4 : offset + 8].tobytes()
            expected_crc = struct.unpack_from(">I", mv, offset + 8 + chunk_len)[0]
            actual_crc = binascii.crc32(mv[offset + 4 : offset + 8 + chunk_len]) & 0xFFFFFFFF
            if actual_crc != expected_crc:
                _add_code(codes, "png_bad_crc")

            chunk_data_start = offset + 8
            offset += 12 + chunk_len

            if not _is_ascii_letters(chunk_type_bytes):
                _add_code(codes, "png_chunk_not_allowed")
                chunk_index += 1
                continue

            ctype = chunk_type_bytes.decode("ascii")

            if chunk_index == 0 and ctype != "IHDR":
                _add_code(codes, "png_bad_ihdr")
            elif ctype == "IHDR":
                if chunk_index != 0 or seen_ihdr:
                    _add_code(codes, "png_bad_ihdr")
                elif chunk_len != 13:
                    _add_code(codes, "png_bad_ihdr")
                else:
                    width, height, bit_depth, color_type, compression, filter_method, interlace = (
                        struct.unpack_from(">IIBBBBB", mv, chunk_data_start)
                    )
                    valid_depths = PNG_VALID_COLOR_DEPTHS.get(color_type)
                    if (
                        valid_depths is None
                        or bit_depth not in valid_depths
                        or compression != 0
                        or filter_method != 0
                        or interlace != 0
                    ):
                        _add_code(codes, "png_bad_ihdr")
                    else:
                        channels = PNG_COLOR_CHANNELS[color_type]
                        row_bytes = (width * channels * bit_depth + 7) // 8
                        raw_bytes = height * row_bytes
                        # SECURITY: reject zero, oversized, or decompression-bomb dimensions
                        # using integer arithmetic on IHDR fields only.
                        if (
                            width == 0
                            or height == 0
                            or width > dim_cap
                            or height > dim_cap
                            or (width * height) > pixel_cap
                            or raw_bytes > MAX_RAW_IMAGE_BYTES
                        ):
                            _add_code(codes, "png_dimensions")
                seen_ihdr = True
            elif ctype in PNG_ANIMATED_CHUNKS:
                _add_code(codes, "png_animated")
                if in_idat:
                    ended_idat = True
                    in_idat = False
            elif ctype not in PNG_ALLOWED_CHUNKS:
                _add_code(codes, "png_chunk_not_allowed")
                if in_idat:
                    ended_idat = True
                    in_idat = False
            elif ctype == "IDAT":
                if ended_idat:
                    _add_code(codes, "png_chunk_order")
                seen_idat = True
                in_idat = True
            elif ctype == "PLTE":
                if in_idat:
                    ended_idat = True
                    in_idat = False
                if seen_idat:
                    _add_code(codes, "png_chunk_order")
            elif ctype == "IEND":
                if in_idat:
                    ended_idat = True
                    in_idat = False
                seen_iend = True
            else:
                if in_idat:
                    ended_idat = True
                    in_idat = False

            chunk_index += 1

        if not seen_iend and "png_truncated" not in codes:
            _add_code(codes, "png_truncated")
        if seen_iend and not seen_idat and "png_truncated" not in codes:
            _add_code(codes, "png_missing_idat")
    except Exception:
        # SECURITY: fail closed on any unexpected parse error.
        _add_code(codes, "png_truncated")

    return _result(codes)
