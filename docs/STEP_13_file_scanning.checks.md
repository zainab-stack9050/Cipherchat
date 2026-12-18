# Step 13 Acceptance Checks: Upload Scanner

Report each check as PASS or FAIL with the command or action used. "Valid carrier" means one built by `tests/carriers.py` or produced by the real embed functions in Chrome.

## Part A: shared rules and config

- [ ] A1. `PROJECT_MAIN.md` (already edited by Prompt 0) contains row 13 in the step index, security rule 13, the two `SCAN_*` variables, and the read-only clarification for Step 10 task 10. This Part did not edit it.
- [ ] A2. `SCAN_MAX_IMAGE_DIM=0` or a non-number makes the app refuse to start with a clear `ConfigError` (same behaviour as the other numeric settings).
- [ ] A5. `requirements.txt` is unchanged.

## Part B: scanner cores

PNG (Python and JavaScript each):

- [ ] B1. A valid minimal PNG is `clean`.
- [ ] B2. Each of these is `blocked` with exactly the expected code: wrong signature, truncated file, IHDR not first, one flipped CRC byte, a `tEXt` chunk, an `eXIf` chunk, an `acTL` chunk, IDAT chunks separated by another chunk, missing IDAT, 100 bytes of trailing data after IEND, a ZIP appended after IEND, width 5000, 4096 x 4096 where the pixel cap is lowered by the test, a tiny file declaring a huge size, interlace flag set.
- [ ] B3. A PNG produced by `canvas.toBlob` in Chrome after a real embed is `clean` (if it is not, the allowlist is widened and the change is reported).



Text (JavaScript):

- [ ] B9. Normal text is `clean`. A string with U+202E is `suspicious` with `text_bidi_control`. A string with U+200B is `suspicious` with `text_invisible_char`. A string with U+200C is `suspicious` in normal mode and `clean` when `stegoCarriersExpected` is true.
- [ ] B10. `javascript:alert(1)`, `http://203.0.113.5/x`, `http://xn--pple-43d.com`, and `http://trusted.com@evil.example` produce `text_url_dangerous_scheme`, `text_url_ip_host`, `text_url_punycode`, `text_url_userinfo` respectively. `https://example.com/page` produces none.

Cross-language:

- [ ] B11. Python and JavaScript return the same verdict and the same set of codes for every vector in `tests/scan_vectors.json`.
- [ ] B12. No function in `scanner.py` imports `zlib`, `PIL` or `numpy`, and none calls an inflate or decode routine (grep reported).
- [ ] B13. Malformed input of every kind (empty bytes, 1 byte, random bytes, length fields near 2^32) returns `blocked` without an exception and without allocating memory proportional to a declared length.

## Part C: server gate

- [ ] C1. Alice sends a valid stego PNG built by the real browser embed to Bob: accepted, queued, delivered, acknowledged, row deleted.
- [ ] C4. For an accepted message the stored `ciphertext` equals the submitted base64 byte for byte (the server did not touch it).
- [ ] C7. Rate limits, queue limits, contact approval and ownership-on-acknowledge behave as before.
- [ ] C8. Every test that was changed to use a valid carrier is listed with the reason. No assertion was removed or loosened.

## Part D: browsers

Sender:

- [ ] D1. Choosing a PNG with a ZIP appended, or with a `tEXt` chunk, shows a blocked message with the code and disables Send. Verify in DevTools that `createImageBitmap` was not called for that file.
- [ ] D2. Choosing a 5000 x 5000 PNG is blocked before decoding.
- [ ] D5. A cover whose LSB statistic looks suspicious shows a warning that needs an explicit "send anyway"; it does not block.
- [ ] D6. A text message with a bidi control character or a dangerous URL shows a warning before send; it is still sendable after confirmation.

Receiver:

- [ ] D10. A received text with U+202E shows a visible `[U+202E]` marker and the warning banner; the text direction is not changed.
- [ ] D11. A received text containing `https://example.com` produces no `<a>` element anywhere in the DOM.
- [ ] D12. Text stego still works: the zero-width carriers in the outer string do **not** trigger `text_invisible_char`, but the same characters in a normal message do.
- [ ] D13. Order check: the scan runs after signature verification and before any decode or extraction (show the code location).

## Part E: regression and evidence

- [ ] E2. All `node --test` suites pass, including `tests/test_scanner.mjs`.
- [ ] E3. `python -m bandit app.py api.py auth.py config.py events.py extensions.py models.py cleanup.py audit.py scanner.py -q` reports no new issues.
- [ ] E4. `python -m pip check` is clean.
- [ ] E5. `docs/SCANNER.md` exists and states the limits (no antivirus claims, cannot scan the encrypted secret, no zero-day detection).
- [ ] E6. `evidence/step13/` contains test output and a vector results table.
