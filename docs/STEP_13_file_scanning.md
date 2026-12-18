# Step 13: Upload Scanner (File Safety Gate)

**Checks:** [STEP_13_file_scanning.checks.md](./STEP_13_file_scanning.checks.md).

This step is split into Parts A to E. Each Part is implemented in its own session with its own prompt (see `STEP_13_ANTIGRAVITY_PROMPTS.md`). Do not read ahead and do not implement a later Part.

---

## What this module is (and is not)


It is **not an antivirus**. It cannot detect unknown malware inside a well-formed file, and it cannot scan the encrypted secret hidden inside a stego file (the server never has a key). State these limits in the report and viva notes.

## Scope decisions (approved by the team)

2. The server may do **read-only structural checks** on the carrier bytes it already receives: walk chunk headers, check lengths, CRCs and ordering. It must never inflate or decode pixel data, never resize, re-encode or modify the bytes, and never repair a file (the sender's signature covers the SHA-256 of the exact bytes, so any edit would break verification). It can only accept or reject.
5. Tooling is pure Python and plain JavaScript. No new library, no external service. (ClamAV or YARA would be an optional extra later and is out of scope here.)

## Contract changes (all other contracts are unchanged)

These edits to `PROJECT_MAIN.md` need explicit approval before they are applied. Prompt 0 applies the changes of Steps 13, 14 and 15 together, so do not apply them again here:

| Where | Change |
| --- | --- |
| Section 3 step index | Add row 13 |
| Section 7 | Add rule 13: every carrier is scanned by the sender, the server and the receiver; the server's scan is read-only |
| Step 10 task 10 wording | "Never decode, resize or re-encode the image" stays true for pixels; read-only chunk-structure checks are now allowed |
| Section 14 | New variables `SCAN_MAX_IMAGE_DIM` (default `4096`) and `SCAN_MAX_IMAGE_PIXELS` (default `16777216`) |


## Verdicts and reason codes

A scan returns `{verdict, codes}`. `verdict` is `clean`, `suspicious` or `blocked`. `codes` is a list of fixed strings from the tables below. The same codes are used in Python and JavaScript and must never contain file content.

### PNG rules (`blocked`)

| Code | Rule |
| --- | --- |
| `png_bad_signature` | First 8 bytes are not the PNG signature |
| `png_truncated` | A chunk length runs past the end of the file, or the file ends before IEND |
| `png_bad_ihdr` | IHDR is not the first chunk, is not 13 bytes, or has an invalid colour type / bit depth pair, compression, filter, or interlace other than 0 |
| `png_bad_crc` | Any chunk CRC-32 does not match |
| `png_chunk_not_allowed` | Chunk type not in the allowlist `IHDR PLTE IDAT IEND tRNS sRGB gAMA cHRM pHYs sBIT` (so no `tEXt zTXt iTXt eXIf iCCP` or private chunks) |
| `png_animated` | `acTL`, `fcTL` or `fdAT` present |
| `png_chunk_order` | IDAT chunks not contiguous, PLTE after IDAT, IEND not last |
| `png_missing_idat` | No IDAT chunk |
| `png_trailing_data` | Any byte after the end of IEND |
| `png_dimensions` | Width or height is 0 or above `SCAN_MAX_IMAGE_DIM`, width x height above `SCAN_MAX_IMAGE_PIXELS`, or the raw decoded size computed from IHDR is above 64 MiB (compression-bomb guard, computed arithmetically, never by inflating) |

The agent must verify which chunks Chrome's `canvas.toBlob("image/png")` really emits, and widen the allowlist only if an honest embedded cover would otherwise be rejected. Report any change.



| Code | Rule |
| --- | --- |
| `wav_chunk_not_allowed` | Any chunk other than `fmt ` and `data` (this includes `LIST`, `id3 `, `bext`, custom chunks) |
| `wav_chunk_order` | `fmt ` is not first, or `data` is not second |
| `wav_bad_fmt` | `fmt ` size is not 16, or channels not 1 or 2, or `blockAlign` / `byteRate` inconsistent with channels and sample rate |
| `wav_not_pcm16` | Format tag is not 1 or bits per sample is not 16 |
| `wav_sample_rate` | Sample rate outside 8000 to 192000 |
| `wav_data_size` | `data` length is odd, zero, or not a multiple of `blockAlign` |
| `wav_trailing_data` | Any byte after the `data` chunk |

### Text rules (`suspicious`, never `blocked`)

Text is always rendered with `textContent`, so XSS is not the risk. The risks are spoofing and phishing.

| Code | Rule |
| --- | --- |
| `text_bidi_control` | U+202A to U+202E or U+2066 to U+2069 present (can reorder text to disguise it) |
| `text_invisible_char` | U+200B, U+2060, U+FEFF, U+180E present; U+200C and U+200D also count **except** inside a text-stego message where they are the expected carriers |
| `text_control_char` | C0/C1 control characters other than tab, CR, LF |
| `text_url_dangerous_scheme` | `javascript:`, `data:`, `vbscript:` or `file:` appears |
| `text_url_ip_host` | A URL whose host is a raw IP address |
| `text_url_punycode` | A URL host containing an `xn--` label |
| `text_url_userinfo` | A URL with `user@host` form (`http://trusted.com@evil.com`) |

Display behaviour for text: never create links (no auto-linking), show bidi controls as visible markers such as `[U+202E]` instead of applying them, and show a warning banner listing the codes. Text is never refused because of these codes.

### Advisory only (never blocks, sender side only)

| Code | Rule |
| --- | --- |

---

## Code layout

| File | Role |
| --- | --- |
| `scanner.py` (new) | Pure functions `scan_png(data: bytes)`, `scan_wav(data: bytes)`; no Flask, no Pillow, no inflate. Returns a small dataclass or dict `{verdict, codes}` |
| `static/js/scanner.js` (new) | ES module with `scanPng(bytes)`, `scanWav(bytes)`, `scanText(text, {stegoCarriersExpected})`, `sanitizeWav(bytes)`, `lsbAdvisory(...)`; same codes as Python |
| `events.py` | Call `scanner.scan_png` / `scan_wav` inside `_validate_envelope`, after the existing size and magic-byte checks |
| `config.py`, `.env.example` | `SCAN_MAX_IMAGE_DIM`, `SCAN_MAX_IMAGE_PIXELS` |
| `tests/scan_vectors.json` (new) | Named test vectors (base64 bytes + expected verdict + codes) shared by the Python and JavaScript tests |
| `tools/gen_scan_vectors.py` (new) | Generates the vectors file |
| `tests/test_scanner.py`, `tests/test_step13.py`, `tests/test_scanner.mjs` (new) | Unit, server and parity tests |
| `docs/SCANNER.md` (new) | Rules, limits and viva notes |

---

## Tasks

### Part A: Spec, shared rules and config

1. Check that Prompt 0 has already applied this step's contract changes to `PROJECT_MAIN.md`. If any are missing, stop and tell the user; do not apply them yourself.
2. Add the two config variables with validation in `config.py` and names (no real values needed) in `.env.example`.
3. Add the new audit reasons.

### Part B: Scanner cores (Python and JavaScript)

2. Implement `static/js/scanner.js` with `scanPng`, `scanWav`, `scanText`, `sanitizeWav`, and the advisory function.
4. Tests: `tests/test_scanner.py` and `tests/test_scanner.mjs` both load `tests/scan_vectors.json` and must agree on every vector.

### Part C: Server gate

2. Store and relay the bytes exactly as received. Never re-encode.
4. New `tests/test_step13.py` for the server behaviour.

### Part D: Sender and receiver browsers

Sender (`// SCAN HOOK` comments):

1. PNG cover: run `scanPng` on the raw file bytes **before** `createImageBitmap` so a hostile file is never decoded. Run `scanPng` again on the generated stego PNG before sending (self-test: an honest output must pass the server rules).
3. Show clear messages using the codes. `blocked` disables Send. `suspicious` (advisory LSB check, text codes) shows a warning and requires an explicit "send anyway" confirmation.
4. Text composers (normal chat and text stego cover/secret): run `scanText` and show warnings.

Receiver:

6. After decryption, run `scanText` on received text (and on both the cover and the extracted secret for text stego). Render with `textContent`, never create links, replace bidi controls with visible markers, add the warning banner for `suspicious`.
7. Rows already queued before this step are not server-scanned; the receiver scan covers them.

### Part E: Tests, evidence and documentation

1. Run the full regression: all pytest suites, `node --test` suites, Bandit, `pip check`. Report totals before and after.
2. Add `docs/SCANNER.md` (rules, where each check runs, why the server only rejects, limits, viva Q&A) and a short README section.
3. Save evidence under `evidence/step13/` (test output and a table of vector results).
4. Leave `docs/STEP_12_report_and_viva.md` and the final README security section alone; Step 15 Part C updates them once for the whole program.

---

## Must not do

- Do not inflate, decode, resize, re-encode or edit any carrier on the server.
- Do not add a library or an external service.
- Do not log file content, file names or base64 anywhere. Only fixed reason names.
- Do not use `innerHTML`, inline scripts or inline handlers; do not create `<a>` elements from message text.
- Do not weaken an existing test. A test may be changed only to use a valid carrier, and each change must be listed.

## Security checklist

- [ ] The server rejects but never alters a carrier.
- [ ] The receiver does not trust the server's scan; it scans again before decoding.
- [ ] No decode of a carrier happens before its scan on either browser path.
- [ ] Python and JavaScript produce the same verdict and codes for every shared vector.
- [ ] Every new `catch` fails closed (a scanner error means `blocked`).

## Commits

One commit per Part: `step 13A: scan rules and vectors`, `step 13B: scanner cores`, `step 13C: server scan gate`, `step 13D: browser scan hooks`, `step 13E: tests, evidence, docs`.
