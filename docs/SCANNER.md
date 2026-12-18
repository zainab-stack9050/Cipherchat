# Upload Scanner & Content-Validation Gate (Step 13)

## 1. Purpose and Scope


Every scan returns `{verdict, codes}` where:
- `verdict` is `"clean"`, `"suspicious"`, or `"blocked"`.
- `codes` is a list of fixed reason identifiers (never filenames, file contents, or base64 payloads).

All structural parsers **fail closed**: any unexpected error or malformed length returns `"blocked"`. Every declared length is checked against the remaining byte buffer *before* reading or slicing so inputs with lengths near $2^{32}$ cannot trigger large allocations.

---

## 2. Honest Security Limits

This module is a **strict content-validation gate**, **not an antivirus**.

### What this does not protect against

3. **Compromised endpoints:** Malware or malicious extensions on the sender's or recipient's device can read plaintext or media before encryption or after decryption.
4. **A malicious server serving altered JavaScript:** Because the browser downloads `static/js/*.js` from the server, a malicious server could serve modified front-end code that bypasses client checks or exfiltrates plaintext.
5. **Traffic metadata:** The server still observes sender/recipient identities, connection timing, message counts, and approximate payload sizes.
6. **In-memory rate limits resetting on restart:** Socket and `Flask-Limiter` (`memory://`) rate-limit counters reset on server restart (unlike the SQLite-backed login lockout).

### Additional design constraints

- **Server never repairs or re-encodes:** The server only accepts or rejects carriers; it never strips chunks, trims trailing bytes, or decodes pixels/samples.
- **Advisory LSB statistic is heuristic only:** `cover_lsb_suspicious` uses a pairs-of-values $\chi^2$ check on the sender side. At low payload fill or with certain cover textures it cannot reliably distinguish clean covers from embedded ones, so it is advisory only and never blocks.

---

## 3. Why the Server Only Accepts or Rejects


- If the server stripped metadata chunks, trimmed trailing bytes, or re-encoded pixels/samples, the carrier's SHA-256 hash would change and the recipient's signature verification would fail.

Therefore:

---

## 4. What Is Checked Where

| Layer | Target | Checks Performed | On Failure / Warning |
| --- | --- | --- | --- |
| **Sender browser** (`chat.js`) | Raw PNG cover (before `createImageBitmap`) | `scanPng()` structural, CRC, allowlist, dimension, and arithmetic pixel-bytes checks | `blocked` disables Send; image is never decoded or previewed |
| **Sender browser** (`chat.js`) | Decoded PNG RGBA cover pixels | `lsbAdvisory(..., { kind: "png" })` pairs-of-values check | `suspicious` (`cover_lsb_suspicious`); warns and requires explicit **Send anyway** confirmation |
| **Sender browser** (`chat.js`) | Generated stego PNG (after `encryptStego`) | `scanPng()` self-test before socket emit | Fail closed; refuses to emit if output fails canonical checks |
| **Server** | `text` envelopes | Envelope schema, sizes, base64, and field validation only (ciphertext is E2EE) | Server cannot scan encrypted plaintext |

---

## 5. Validation Rules and Reason Codes

### PNG Rules (`verdict: "blocked"`)

Implemented identically in `scanner.py` (`scan_png`) and `static/js/scanner.js` (`scanPng`), without inflating `IDAT` or decoding pixels:

| Code | Rule |
| --- | --- |
| `png_bad_signature` | Missing or non-matching 8-byte PNG signature (`89 50 4E 47 0D 0A 1A 0A`). |
| `png_truncated` | Chunk header incomplete (`< 12` bytes), declared chunk length exceeds remaining bytes, or file ends before `IEND`. |
| `png_bad_ihdr` | `IHDR` is not the first chunk, appears more than once, length $\ne 13$, invalid `(color_type, bit_depth)` pair, compression $\ne 0$, filter $\ne 0$, or interlace $\ne 0$. |
| `png_bad_crc` | Any chunk's CRC-32 does not match its type + data bytes. |
| `png_chunk_not_allowed` | Chunk type is not 4 ASCII letters or not in the allowlist: `IHDR PLTE IDAT IEND tRNS sRGB gAMA cHRM pHYs sBIT` (blocks `tEXt`, `zTXt`, `iTXt`, `eXIf`, `iCCP`, private chunks). |
| `png_animated` | Animated PNG chunk present (`acTL`, `fcTL`, or `fdAT`). |
| `png_chunk_order` | Non-contiguous `IDAT` chunks, `PLTE` appearing after `IDAT`, or valid PNG chunks appearing after `IEND`. |
| `png_missing_idat` | File reaches `IEND` without any `IDAT` chunk. |
| `png_trailing_data` | Raw non-chunk bytes present after `IEND` (e.g., an appended ZIP archive). |
| `png_dimensions` | Width or height is `0` or $> \text{SCAN\_MAX\_IMAGE\_DIM}$ (default `4096`), `width * height` $> \text{SCAN\_MAX\_IMAGE\_PIXELS}$ (default `16777216`), or arithmetically computed raw uncompressed scanline byte size $> 64\text{ MiB}$. |

*Note on `canvas.toBlob("image/png")` allowlist verification:* Checked in Chrome (`tests/test_scanner.mjs` vector/browser check B3); Chrome's `canvas.toBlob` output passes `scanPng` with the default allowlist above, so no widening was required.


Implemented identically in `scanner.py` (`scan_wav`) and `static/js/scanner.js` (`scanWav`), enforcing the canonical 44-byte header + `data` layout produced by `sanitizeWav`:

| Code | Rule |
| --- | --- |
| `wav_chunk_not_allowed` | Any chunk other than `fmt ` and `data` (rejects `LIST`, `id3 `, `bext`, `JUNK`, custom chunks). |
| `wav_chunk_order` | `fmt ` is not first, `data` is not second, or duplicate `fmt ` / `data` chunks exist. |
| `wav_bad_fmt` | `fmt ` size $\ne 16$, channel count not `1` or `2`, `blockAlign != channels * 2`, or `byteRate != sampleRate * blockAlign`. |
| `wav_sample_rate` | Sample rate outside `8000`–`192000` Hz. |
| `wav_data_size` | `data` chunk length is `0`, odd, exceeds remaining file bytes, or is not a multiple of `blockAlign`. |
| `wav_trailing_data` | Extra bytes present after the `data` chunk (e.g., an appended executable). |

### Text Rules (`verdict: "suspicious"`, never `blocked`)

Implemented in `static/js/scanner.js` (`scanText`). Because all text is rendered via `textContent`, XSS is already prevented; these rules warn against spoofing and phishing:

| Code | Rule |
| --- | --- |
| `text_bidi_control` | Unicode bidirectional control characters `U+202A`–`U+202E` or `U+2066`–`U+2069`. Displayed as visible `[U+XXXX]` markers by `formatBidiText()`. |
| `text_invisible_char` | `U+200B`, `U+2060`, `U+FEFF`, `U+180E`; also `U+200C` and `U+200D` **except** when `stegoCarriersExpected: true` (the verified outer cover of a `text` stego message). |
| `text_control_char` | C0/C1 control characters (`0x00`–`0x1F`, `0x7F`–`0x9F`) other than tab (`\t`), LF (`\n`), and CR (`\r`). |
| `text_url_dangerous_scheme` | `javascript:`, `data:`, `vbscript:`, or `file:` URI scheme present. |
| `text_url_ip_host` | `http(s)://` URL whose host is a raw IPv4, bracketed IPv6, or integer/hex IP address. |
| `text_url_punycode` | `http(s)://` URL host containing an `xn--` IDNA label. |
| `text_url_userinfo` | `http(s)://` URL authority containing `@` (`user@host` spoofing). |

### Advisory Rule (`verdict: "suspicious"`, sender side only)

| Code | Rule |
| --- | --- |

---

## 6. Configuration

Defined in [`config.py`](../config.py) and [`.env.example`](../.env.example):

- `SCAN_MAX_IMAGE_DIM` (default `4096`): maximum image width or height in pixels; must be a positive integer (`ConfigError` on `0` or non-integer).
- `SCAN_MAX_IMAGE_PIXELS` (default `16777216`): maximum `width * height`; must be a positive integer.

---

## 7. Likely Viva Questions & Short Answers

1. **Why doesn't the server strip metadata chunks or repair malformed PNGs/WAVs before forwarding them?**
   Because the sender's ECDSA signature covers the SHA-256 digest of the exact transmitted carrier bytes. Any server-side modification would break signature verification on the recipient's device, and decoding untrusted files on the server would expand the server's attack surface.

2. **Why do both the sender, server, and receiver run the scanner?**
   The sender check protects the sender's browser before `createImageBitmap` and gives immediate code-level feedback. The server gate protects the queue from malformed carriers sent by a script bypassing the browser UI. The receiver check is authoritative in case the server is compromised or a queued message predates the server gate.

3. **How do you prevent decompression bombs in `scanner.py` without calling `zlib.decompress`?**
   `scan_png` reads only the 13-byte `IHDR` chunk, checks `width`, `height`, and `width * height` against `SCAN_MAX_IMAGE_DIM` and `SCAN_MAX_IMAGE_PIXELS`, and computes `height * ceil((width * channels * bit_depth) / 8)` with integer arithmetic against a 64 MiB cap—without ever inflating `IDAT`.

4. **Can the server scan the secret message inside a stego image or encrypted chat message?**

5. **Is this scanner an antivirus? Could malware still pass through?**
   No, it is a strict structural content-validation gate, not an antivirus. It rejects polyglots, trailing archives/executables, disallowed metadata chunks, and invalid formats, but it cannot detect unknown malware or zero-day decoder payloads hidden inside structurally valid `IDAT` pixels or PCM samples.


   Returning generic error strings on the server avoids leaking parser internals or helping an attacker probe server validation edge cases, while the honest sender's browser already runs the exact same rules locally and displays the detailed codes to the user.

8. **Why do `U+200C` and `U+200D` trigger `text_invisible_char` in normal chat, yet pass inside text stego?**
   In normal chat and inside extracted secrets, invisible zero-width joiners can be used for spoofing or hidden fingerprinting. In a verified `text` stego message (`kind === "text"`), `U+200C` and `U+200D` are the expected stego carrier characters in the outer cover, so `scanText` sets `stegoCarriersExpected: true` only for that outer layer after decryption and extraction—while still scanning the extracted secret with `stegoCarriersExpected: false`.

---

## 8. Attachments (Step 14)

### Why the Server Is Blind and the Receiver Is the Enforcement Point


- **Sender browser (`static/js/attachments.js`):** Before encryption, the honest sender cleans the file by rebuilding it from pixels or PCM samples:
  - **Images (`prepareImageAttachment`):** Enforces `ATTACH_INPUT_MAX_BYTES` (25 MiB), identifies PNG or JPEG strictly from magic bytes (refusing SVG, GIF, WebP, BMP, HEIC), scans the raw input with `scanPng` or `scanJpeg(..., { allowInputExif: true })` **before** calling `createImageBitmap` (preventing decompression bombs), applies camera orientation (`imageOrientation: "from-image"`), downscales the longest edge to `ATTACH_IMAGE_MAX_EDGE` (`1600`), re-encodes via Canvas (`image/png` only when a PNG has transparency, otherwise `image/jpeg` at quality `0.85`, shrinking by 25% up to 3 times if above `MAX_ATTACH_IMAGE_BYTES` = 3 MiB), and self-tests the output with `scanAttachment`. Rebuilding via Canvas drops all EXIF/GPS metadata, comments, and trailing bytes.
  - For `attach_image`, `scanAttachment` detects PNG or JPEG from magic bytes and runs `scanPng` or strict `scanJpeg` (`allowInputExif: false`). Any `APP1` (EXIF/XMP), `COM`, non-ICC `APP2`, arithmetic/lossless SOF, bad segment/order, or trailing data returns `blocked`.
  - Any `blocked` verdict or scanner exception fails closed with `"unsafe file"` and renders nothing.

### Attachment JPEG Rules (`scanJpeg`, JavaScript only)

| Code | Rule |
| --- | --- |
| `jpg_bad_signature` | Does not start with `FF D8 FF`. |
| `jpg_truncated` | Segment length exceeds remaining bytes or file ends before `EOI`. |
| `jpg_marker_not_allowed` | Any marker outside `SOI`, `APP0`, `DQT`, `SOF0`–`SOF2`, `DHT`, `DRI`, `SOS`, `RSTn`, `EOI`, plus at most one single-chunk `APP2` (`ICC_PROFILE\0`) before `SOS` (widened after verifying Chrome `canvas.toBlob("image/jpeg")` emits an ICC `APP2` segment; sender input only may pass one `Exif\0\0` `APP1` via `allowInputExif: true` so orientation is preserved before Canvas strips it). Rejects `COM`, `APP1` (on receiver), arithmetic/lossless SOF (`SOF9` etc.), and `APP3`–`APP15`. |
| `jpg_bad_segment` | Segment length $< 2$, `APP0` $> 64$ bytes, `APP2` ICC $> 4096$ bytes or invalid ICC header (`seq != 1`, `total != 1`, `iccSize != iccLen`, or missing `acsp`), or malformed `SOF`/`SOS`/`DQT`/`DHT`/`DRI`. |
| `jpg_bad_order` | `SOF` after `SOS`, duplicate `SOF`, `APP2` ICC after `SOS` or duplicate `APP2`, or `SOS` before `SOF`/`DQT`/`DHT`. |
| `jpg_missing_sof` / `jpg_missing_sos` | Required `SOF` or `SOS` segment absent before `EOI`. |
| `jpg_dimensions` | Width or height is `0` or $> \text{SCAN\_MAX\_IMAGE\_DIM}$, or `width * height` $> \text{SCAN\_MAX\_IMAGE\_PIXELS}$. |
| `jpg_trailing_data` | Any byte present after `EOI`. |

### Attachment Viva Questions (6)

   Because ordinary attachments are AES-256-GCM encrypted in the sender's browser before leaving the client, using an ephemeral ECDH key shared only with the recipient. The server never holds the key and sees only an opaque ciphertext blob (`ct`).

2. **If the server is blind, what stops a malicious sender from sending an uncleaned photo with GPS EXIF, an SVG with script, or a polyglot archive?**


4. **Why does `prepareImageAttachment` run `scanPng`/`scanJpeg` *before* calling `createImageBitmap`, and why is `allowInputExif` enabled only there?**
   Scanning the raw container headers before `createImageBitmap` stops malformed containers and huge-dimension decompression bombs from ever reaching the browser's image decoder. Allowing one `Exif\0\0` `APP1` segment solely on the sender's raw input lets `createImageBitmap(..., { imageOrientation: "from-image" })` rotate camera photos upright before Canvas strips all EXIF/GPS; the receiver always runs `scanJpeg` with `allowInputExif: false` so no `APP1` can ever pass to a recipient.

5. **How is the server protected against denial-of-service from oversized or flooded encrypted attachments without decrypting them?**

6. **Why does the wire format omit the original filename and MIME type?**

