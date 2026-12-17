"""Unit, vector-parity, static-import, and robustness tests for `scanner.py`."""

from __future__ import annotations

import ast
import base64
import json
import os
import re
import struct
from pathlib import Path

import pytest

import scanner
from tests.carriers import PNG_SIGNATURE, make_idat_payload, make_ihdr, make_png, png_chunk

ROOT_DIR = Path(__file__).resolve().parent.parent
VECTORS = json.loads((ROOT_DIR / "tests" / "scan_vectors.json").read_text(encoding="utf-8"))[
    "vectors"
]


@pytest.mark.parametrize("vec", VECTORS, ids=[v["name"] for v in VECTORS])
def test_scan_vectors(vec: dict) -> None:
    if vec.get("js_only"):
        pytest.skip("JavaScript-only vector (server cannot inspect encrypted attachments)")
    raw = base64.b64decode(vec["data_b64"])
    result = scanner.scan_png(raw)
    assert result["verdict"] == vec["expected_verdict"]
    assert set(result["codes"]) == set(vec["expected_codes"])


def test_b2_4096_pixel_cap_and_chrome_rgba_default_cap() -> None:
    # A 4096x4096 8-bit RGBA image (what Chrome canvas.toBlob emits) fits under
    # default caps (16,777,216 pixels, 64 MiB pixel bytes), and fails when the
    # pixel cap is lowered.
    idat = make_idat_payload(1, 1)
    png_4096_rgba = make_png(4096, 4096, bit_depth=8, color_type=6, idat_chunks=[idat])
    assert scanner.scan_png(png_4096_rgba) == {"verdict": "clean", "codes": []}
    lowered = scanner.scan_png(png_4096_rgba, max_pixels=16_000_000)
    assert lowered == {"verdict": "blocked", "codes": ["png_dimensions"]}


def test_b12_scanner_has_no_forbidden_imports_or_inflate() -> None:
    source = (ROOT_DIR / "scanner.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])

    assert imported.isdisjoint({"zlib", "PIL", "Pillow", "numpy"})
    assert not re.search(r"\b(decompress|inflate|Image\.open|frombytes)\b", source)


def test_b13_malformed_and_huge_length_inputs_fail_closed() -> None:
    # Empty, 1-byte, and pseudo-random payloads
    for sample in (b"", b"\x00", b"\x89", os.urandom(64), os.urandom(512)):
        png_res = scanner.scan_png(sample)
        assert png_res["verdict"] == "blocked" and png_res["codes"]

    # Length fields near 2^32 must fail immediately without large allocation
    huge_png = (
        PNG_SIGNATURE
        + png_chunk(b"IHDR", make_ihdr(1, 1))
        + struct.pack(">I", 0xFFFFFFFF)
        + b"IDAT\x00\x00\x00\x00"
    )
    assert scanner.scan_png(huge_png) == {"verdict": "blocked", "codes": ["png_truncated"]}

    # Non-bytes inputs fail closed
    assert scanner.scan_png(None) == {"verdict": "blocked", "codes": ["png_bad_signature"]}  # type: ignore[arg-type]
