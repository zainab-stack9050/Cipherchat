/**
 * Unit tests for Step 14 Part C generalised crypto and image attachment gate.
 * Run with: node --test tests/test_attachments.mjs
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

if (typeof globalThis.window === "undefined") {
  globalThis.window = { crypto: globalThis.crypto };
}

import * as crypto from "../static/js/crypto.js";
import {
  detectImageFormat,
  prepareImageAttachment,
  validateReceivedAttachment,
} from "../static/js/attachments.js";
import {
  ATTACH_IMAGE_MAX_EDGE,
  ATTACH_INPUT_MAX_BYTES,
  DEFAULT_MAX_IMAGE_DIM,
  DEFAULT_MAX_IMAGE_PIXELS,
  scanAttachment,
} from "../static/js/scanner.js";

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const vectorsDoc = JSON.parse(
  await fs.readFile(path.join(ROOT_DIR, "tests", "scan_vectors.json"), "utf8")
);
const VECTORS = new Map(vectorsDoc.vectors.map((v) => [v.name, new Uint8Array(Buffer.from(v.data_b64, "base64"))]));

const alice = await crypto.generateIdentity();
const bob = await crypto.generateIdentity();
const bobEcdhJwk = await crypto.exportPublicJwk(bob.ecdh.publicKey);

test("C1: selfTest and text encryption/signing/decryption work identically", async () => {
  const results = await crypto.selfTest();
  assert.ok(results.length >= 9);
  for (const r of results) {
    assert.equal(r.passed, true, `selfTest failed: ${r.case} (${r.got})`);
  }

  const msg = "Ordinary text ✓";
  const env = await crypto.encryptText({
    ownIdentity: alice,
    recipientEcdhJwk: bobEcdhJwk,
    sender: "alice",
    recipient: "bob",
    text: msg,
  });
  assert.equal(env.kind, "text");
  crypto.assertTextEnvelope(env);
  await crypto.verifyTextSignature(env, alice.ecdsa.publicKey);
  await crypto.verifyMessageSignature(env, alice.ecdsa.publicKey);
  const plain = await crypto.decryptText({ ownEcdhPrivateKey: bob.ecdh.privateKey, env });
  assert.equal(plain, msg);
});

test("C2: attach_image binds kind in both ECDSA signature and AES-GCM AAD", async () => {
  const pngBytes = VECTORS.get("png_valid_minimal");
  const env = await crypto.encryptPayload({
    ownIdentity: alice,
    recipientEcdhJwk: bobEcdhJwk,
    sender: "alice",
    recipient: "bob",
    kind: "attach_image",
    bytes: pngBytes,
  });

  assert.equal(env.kind, "attach_image");
  crypto.assertMessageEnvelope(env);
  await crypto.verifyMessageSignature(env, alice.ecdsa.publicKey);

  const decrypted = await crypto.decryptBytes({ ownEcdhPrivateKey: bob.ecdh.privateKey, env });
  assert.deepEqual(decrypted, pngBytes);

  // Mutate kind from attach_image to text -> both signature verification and AAD decryption must fail.
  const relabeled = { ...env, kind: "text" };
  await assert.rejects(
    crypto.verifyMessageSignature(relabeled, alice.ecdsa.publicKey),
    { message: "bad signature" }
  );
  await assert.rejects(
    crypto.decryptBytes({ ownEcdhPrivateKey: bob.ecdh.privateKey, env: relabeled })
  );

  // Mutate text envelope kind to attach_image -> signature verification and decryption must fail.
  const textEnv = await crypto.encryptText({
    ownIdentity: alice,
    recipientEcdhJwk: bobEcdhJwk,
    sender: "alice",
    recipient: "bob",
    text: "hello",
  });
  const textAsAttach = { ...textEnv, kind: "attach_image" };
  await assert.rejects(
    crypto.verifyMessageSignature(textAsAttach, alice.ecdsa.publicKey),
    { message: "bad signature" }
  );
  await assert.rejects(
    crypto.decryptBytes({ ownEcdhPrivateKey: bob.ecdh.privateKey, env: textAsAttach })
  );
});

test("Receiver attachment gate accepts clean PNG/JPEG and blocks hostile payloads with unsafe_file", () => {
  const cleanPng = VECTORS.get("png_valid_minimal");
  const cleanRes = validateReceivedAttachment(cleanPng, "attach_image");
  assert.equal(cleanRes.mime, "image/png");
  assert.equal(cleanRes.blob.type, "image/png");

  const cleanJpg = VECTORS.get("jpeg_valid_minimal");
  const cleanJpgRes = validateReceivedAttachment(cleanJpg, "attach_image");
  assert.equal(cleanJpgRes.mime, "image/jpeg");
  assert.equal(cleanJpgRes.blob.type, "image/jpeg");

  const hostileCases = [
    VECTORS.get("jpeg_trailing_100_bytes"),
    VECTORS.get("jpeg_marker_app1_exif"),
    VECTORS.get("png_chunk_not_allowed_text"),
    VECTORS.get("png_trailing_data_zip"),
    new Uint8Array([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]), // MZ .exe header
    new Uint8Array([]),
  ];

  for (const payload of hostileCases) {
    assert.throws(
      () => validateReceivedAttachment(payload, "attach_image"),
      (err) => err.message === "unsafe file" && err.code === "unsafe_file"
    );
  }
});

test("detectImageFormat identifies PNG/JPEG by magic bytes only and rejects other formats", () => {
  assert.deepEqual(detectImageFormat(VECTORS.get("png_valid_minimal")), { mime: "image/png" });
  assert.deepEqual(detectImageFormat(VECTORS.get("jpeg_valid_minimal")), { mime: "image/jpeg" });
  assert.equal(detectImageFormat(new TextEncoder().encode("GIF89a\x01\x00")), null);
  assert.equal(detectImageFormat(new TextEncoder().encode("RIFF\x00\x00\x00\x00WEBP")), null);
  assert.equal(detectImageFormat(new TextEncoder().encode("<svg></svg>")), null);
  assert.equal(detectImageFormat(new TextEncoder().encode("not an image")), null);
});

test("C7/C8: prepareImageAttachment rejects oversize, unsupported, and unsafe inputs BEFORE createImageBitmap", async () => {
  let decodeCalls = 0;
  const origCreateImageBitmap = globalThis.createImageBitmap;
  globalThis.createImageBitmap = async () => {
    decodeCalls++;
    throw new Error("createImageBitmap must not be called on rejected inputs");
  };

  const makeMockFile = (bytes, declaredSize = bytes.byteLength, type = "image/png") => ({
    size: declaredSize,
    type,
    async arrayBuffer() {
      return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
    },
  });

  try {
    await assert.rejects(
      prepareImageAttachment(null),
      /Choose a PNG or JPEG image file/
    );
    await assert.rejects(
      prepareImageAttachment(makeMockFile(new Uint8Array(0))),
      /empty/i
    );
    await assert.rejects(
      prepareImageAttachment(makeMockFile(new Uint8Array([0x89, 0x50]), ATTACH_INPUT_MAX_BYTES + 1)),
      /25 MiB/
    );

    const unsupported = [
      new TextEncoder().encode("GIF89a\x01\x00"),
      new TextEncoder().encode("RIFF\x00\x00\x00\x00WEBP"),
      new TextEncoder().encode("<svg xmlns='http://www.w3.org/2000/svg'></svg>"),
      new TextEncoder().encode("plain text disguised as png"),
    ];
    for (const raw of unsupported) {
      await assert.rejects(
        prepareImageAttachment(makeMockFile(raw)),
        /attach_unsupported_type/
      );
    }

    const unsafeVectors = [
      ["png_trailing_data_zip", /png_trailing_data/],
      ["png_dimensions_width_5000", /png_dimensions/],
      ["png_dimensions_bomb_raw_size", /png_dimensions/],
      ["png_animated_actl", /png_animated/],
      ["jpeg_marker_com", /jpg_marker_not_allowed/],
      ["jpeg_dimensions_width_5000", /jpg_dimensions/],
      ["jpeg_trailing_zip", /jpg_trailing_data/],
    ];
    for (const [vecName, pattern] of unsafeVectors) {
      await assert.rejects(
        prepareImageAttachment(makeMockFile(VECTORS.get(vecName))),
        pattern
      );
    }

    assert.equal(decodeCalls, 0);
  } finally {
    if (origCreateImageBitmap === undefined) delete globalThis.createImageBitmap;
    else globalThis.createImageBitmap = origCreateImageBitmap;
  }
});

test("Receiver gate fails closed on cross-kind mismatches, invalid kinds, and non-Uint8Array inputs", () => {
  const cleanPng = VECTORS.get("png_valid_minimal");
  const cleanJpg = VECTORS.get("jpeg_valid_minimal");
  const fakeWav = new Uint8Array([0x52,0x49,0x46,0x46,0,0,0,0,0x57,0x41,0x56,0x45]);

  assert.equal(scanAttachment(fakeWav, "attach_image").verdict, "blocked");
  assert.equal(scanAttachment(cleanPng, "attach_audio").verdict, "blocked");

  for (const [payload, kind] of [
    [fakeWav, "attach_image"],
    [cleanPng, "attach_audio"],
    [cleanJpg, "attach_audio"],
    [cleanPng, "text"],
    [cleanPng, "stego"],
    [cleanPng, "unknown_kind"],
    [null, "attach_image"],
    ["not-bytes", "attach_audio"],
  ]) {
    assert.throws(
      () => validateReceivedAttachment(payload, kind),
      (err) => err.message === "unsafe file" && err.code === "unsafe_file"
    );
  }

  assert.ok(ATTACH_IMAGE_MAX_EDGE <= DEFAULT_MAX_IMAGE_DIM);
  assert.ok(ATTACH_IMAGE_MAX_EDGE * ATTACH_IMAGE_MAX_EDGE <= DEFAULT_MAX_IMAGE_PIXELS);
});
