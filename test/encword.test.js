import test from "node:test";
import assert from "node:assert/strict";
import { createCipheriv, createHmac, randomBytes } from "node:crypto";
import {
  encrypt,
  decrypt,
  generateKey,
  parseKey,
  maxPlaintextBytes,
  tokenLengthFor,
  SIGNATURE_CHARS,
  TamperedError,
  TooLongError,
  KeyUnavailableError,
} from "../src/crypto.js";
import { ALPHABET, TERMINATOR, encodeBase64, encodeSeal } from "../src/codec.js";

const key = generateKey();
const otherKey = generateKey();

test("roundtrip for short, empty, unicode and long text", () => {
  const samples = [
    "",
    "hello",
    "the quick brown fox jumps over the lazy dog",
    "héllo 🌍 秘密 🔐",
    "a".repeat(1000),
  ];
  for (const sample of samples) {
    const token = encrypt(sample, { key });
    assert.ok(token.endsWith("???"), "always ends with ???");
    assert.equal(decrypt(token, { key }), sample);
  }
});

test("token body uses only the custom alphabet and the ??? terminator", () => {
  const token = encrypt("custom bytes", { key });
  const body = token.slice(0, -3);
  for (const ch of body) {
    assert.ok(ALPHABET.includes(ch), `unexpected char ${ch}`);
  }
  assert.ok(!body.includes(TERMINATOR), "terminator only at the end");
});

test("same plaintext gives a different token each time (fresh nonce)", () => {
  const a = encrypt("same", { key });
  const b = encrypt("same", { key });
  assert.notEqual(a, b);
});

test("every single-character deletion is detected as tampered", () => {
  const token = encrypt("remove any of them", { key });
  for (let i = 0; i < token.length; i++) {
    const broken = token.slice(0, i) + token.slice(i + 1);
    assert.throws(
      () => decrypt(broken, { key }),
      (err) => err instanceof TamperedError || err instanceof KeyUnavailableError,
      `index ${i}`,
    );
  }
});

test("deleting a chunk and re-adding a similar-looking one is detected", () => {
  const token = encrypt("payload stays authentic", { key });
  const cut = token.indexOf("?");
  const head = token.slice(0, 10);
  const tail = token.slice(cut);
  // Same length, same characters, just swapped order.
  const swapped = head.slice(0, 5) + head.slice(7, 10) + head.slice(5, 7) + tail;
  assert.throws(() => decrypt(swapped, { key }), TamperedError);

  // Replace one char with a neighbour from the alphabet.
  const idx = Math.floor(token.length / 2);
  const replacement = ALPHABET[(ALPHABET.indexOf(token[idx]) + 1) % 64];
  const changed = token.slice(0, idx) + replacement + token.slice(idx + 1);
  assert.throws(() => decrypt(changed, { key }), TamperedError);

  // Delete a char then type a similar one back in a different spot.
  const moved = token.slice(0, idx) + token.slice(idx + 1) + token[idx];
  assert.throws(() => decrypt(moved, { key }), TamperedError);
});

test("missing ??? tail or extra text is rejected", () => {
  const token = encrypt("tail matters", { key });
  assert.throws(() => decrypt(token.slice(0, -3), { key }), TamperedError);
  assert.throws(() => decrypt(token.slice(0, -1), { key }), TamperedError);
  assert.throws(() => decrypt(token + " ", { key }), TamperedError);
  assert.throws(() => decrypt(token + "x", { key }), TamperedError);
  assert.throws(() => decrypt("", { key }), TamperedError);
});

test("modifying the last seal chars or the first body chars is rejected", () => {
  const token = encrypt("seal check", { key });
  const core = token.slice(0, -3);
  for (const pos of [0, 1, 2, core.length - 3, core.length - 2, core.length - 1]) {
    const replacement = ALPHABET[(ALPHABET.indexOf(core[pos]) + 1) % 64];
    const broken = core.slice(0, pos) + replacement + core.slice(pos + 1) + "???";
    assert.throws(
      () => decrypt(broken, { key }),
      (err) =>
        err instanceof TamperedError || err instanceof KeyUnavailableError,
      `pos ${pos}`,
    );
  }
});

test("wrong key and unknown key id are rejected", () => {
  const token = encrypt("secret", { key });
  assert.throws(() => decrypt(token, { key: otherKey }), TamperedError);

  const ring = { 1: key, 2: otherKey };
  const token2 = encrypt("secret", { ring, keyId: 2 });
  assert.equal(decrypt(token2, { ring }), "secret");
  assert.throws(() => decrypt(token2, { key }), KeyUnavailableError);
});

test("key parsing accepts hex and custom-encoded 32-byte keys", () => {
  const hex = key.toString("hex");
  assert.deepEqual(parseKey(hex), key);
  const custom = encodeBase64(key);
  assert.equal(custom.length, 43);
  assert.deepEqual(parseKey(custom), key);
  assert.throws(() => parseKey("nope"));
});

test("length limit is enforced and reported", () => {
  const text = "word ".repeat(50);
  assert.throws(
    () => encrypt(text, { key, maxChars: 100 }),
    (err) => {
      assert.ok(err instanceof TooLongError);
      assert.ok(err.length > err.maxChars);
      assert.ok(err.maxPlaintextBytes < text.length);
      return true;
    },
  );
  const fit = "a".repeat(maxPlaintextBytes(200));
  const token = encrypt(fit, { key, maxChars: 200 });
  assert.ok(token.length <= 200);
  assert.equal(token.length, tokenLengthFor(Buffer.byteLength(fit)));
  assert.equal(decrypt(token, { key }), fit);
});

test("maxPlaintextBytes is the exact boundary", () => {
  for (const max of [100, 180, 200, 297, 1800]) {
    const limit = maxPlaintextBytes(max);
    const token = encrypt(Buffer.alloc(limit), { key, maxChars: max });
    assert.ok(token.length <= max, `max ${max}: ${token.length}`);
    const t = token.length;
    const fullBodyChars = t - 6;
    const bodyBytes = Math.floor((fullBodyChars * 3) / 4);
    assert.ok(bodyBytes >= 30 + limit);
    assert.throws(
      () => encrypt(Buffer.alloc(limit + 1), { key, maxChars: max }),
      (e) => e instanceof TooLongError,
    );
  }
});

test("largest plaintext allowed for the Discord limit fits a message", () => {
  const limit = maxPlaintextBytes(1800);
  const token = encrypt(randomBytes(limit), { key });
  assert.ok(token.length <= 1800);
});

function legacyV1Token(text, k, keyId = 1) {
  const data = Buffer.from(text, "utf8");
  const nonce = randomBytes(12);
  const cipher = createCipheriv("chacha20-poly1305", k, nonce, {
    authTagLength: 16,
  });
  cipher.setAAD(Buffer.concat([Buffer.from("encword/v1", "ascii"), Buffer.from([1, keyId])]));
  const ciphertext = Buffer.concat([cipher.update(data), cipher.final()]);
  const body = Buffer.concat([
    Buffer.from([1, keyId]),
    nonce,
    ciphertext,
    cipher.getAuthTag(),
  ]);
  const seal = createHmac("sha256", k).update(body).digest().subarray(0, 2);
  return encodeBase64(body) + encodeSeal(seal) + TERMINATOR;
}

test("embedded signature travels inside the word and guards every symbol", () => {
  const token = encrypt("sig carries with the text", { key });
  const core = token.slice(0, -TERMINATOR.length);
  const signature = core.slice(-SIGNATURE_CHARS);
  assert.equal(signature.length, 22);
  for (const ch of signature) assert.ok(ALPHABET.includes(ch));

  // Same key on another server (keyring or single key) verifies and decrypts.
  const ring = { 1: key.toString("hex") };
  assert.equal(decrypt(token, { ring }), "sig carries with the text");
  assert.equal(decrypt(token, { key }), "sig carries with the text");
  assert.throws(() => decrypt(token, { key: otherKey }), TamperedError);

  // Changing or dropping any signature symbol is rejected.
  for (let i = 0; i < signature.length; i++) {
    const pos = core.length - SIGNATURE_CHARS + i;
    const replacement = ALPHABET[(ALPHABET.indexOf(core[pos]) + 1) % 64];
    const changed = core.slice(0, pos) + replacement + core.slice(pos + 1) + TERMINATOR;
    assert.throws(() => decrypt(changed, { key }), TamperedError);
  }
  assert.throws(
    () => decrypt(core.slice(0, -1) + TERMINATOR, { key }),
    TamperedError,
  );
});

test("legacy v1 words from before the upgrade still decrypt", () => {
  const old = legacyV1Token("made with the old format", key);
  assert.equal(decrypt(old, { key }), "made with the old format");
  assert.throws(() => decrypt(old, { key: otherKey }), TamperedError);
});

test("deletion, insertion and block removal are rejected across many words", () => {
  for (let n = 0; n < 60; n++) {
    const token = encrypt(`payload ${n} ` + "x".repeat(n % 40), { key });
    for (let i = 0; i < token.length; i++) {
      const deleted = token.slice(0, i) + token.slice(i + 1);
      assert.throws(
        () => decrypt(deleted, { key }),
        (err) => err instanceof TamperedError || err instanceof KeyUnavailableError,
        `word ${n} delete ${i}`,
      );
    }
    const mid = Math.floor(token.length / 2);
    const inserted = token.slice(0, mid) + ALPHABET[7] + token.slice(mid);
    assert.throws(() => decrypt(inserted, { key }), TamperedError);
    const cut = token.slice(0, mid) + token.slice(mid + 4);
    assert.throws(() => decrypt(cut, { key }), TamperedError);
  }
});
