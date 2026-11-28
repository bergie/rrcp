import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import { sha256Hex } from "../src/sha256.js";

const FIPS_VECTORS = [
  ["", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
  ["abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"],
  [
    "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
  ],
];

test("FIPS 180-4 test vectors", () => {
  for (const [input, expected] of FIPS_VECTORS) {
    assert.equal(sha256Hex(input), expected);
  }
});

test("matches the Node.js crypto oracle on varied lengths", () => {
  // lengths around the 55/56/64-byte padding boundaries
  for (const length of [
    0, 1, 3, 31, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 1000, 4096,
  ]) {
    const data = new Uint8Array(length);
    for (let i = 0; i < length; i++) data[i] = (i * 7 + 13) & 0xff;
    assert.equal(
      sha256Hex(data),
      createHash("sha256").update(data).digest("hex"),
      `length ${length}`,
    );
  }
});

test("binary edge bytes hash correctly", () => {
  const data = new Uint8Array(256);
  for (let i = 0; i < 256; i++) data[i] = i;
  assert.equal(
    sha256Hex(data),
    createHash("sha256").update(data).digest("hex"),
  );
});

test("empty bytes match empty-string digest", () => {
  assert.equal(
    sha256Hex(new Uint8Array(0)),
    createHash("sha256").digest("hex"),
  );
});
