import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import {
  ALPHABET,
  TERMINATOR,
  encodeBase64,
  decodeBase64,
  encodeSeal,
  decodeSeal,
} from "./codec.js";

export const VERSION = 2;
export const LEGACY_VERSION = 1;
export const KEY_BYTES = 32;
export const NONCE_BYTES = 12;
export const TAG_BYTES = 16;
export const SEAL_BYTES = 2;
export const HEADER_BYTES = 2;
export const V1_OVERHEAD_BYTES = HEADER_BYTES + NONCE_BYTES + TAG_BYTES;
export const SIGNATURE_BYTES = 16;
export const SIGNATURE_CHARS = 22;
export const OVERHEAD_BYTES = HEADER_BYTES + NONCE_BYTES + 2 * TAG_BYTES;
export const DEFAULT_MAX_CHARS = 1800;

const AAD_PREFIX = Buffer.from("encword/v2", "ascii");
const LEGACY_AAD_PREFIX = Buffer.from("encword/v1", "ascii");
const HKDF_SALT = Buffer.from("encword/v2", "ascii");

export class TamperedError extends Error {
  constructor(reason = "tampered") {
    super(`tampered: ${reason}`);
    this.name = "TamperedError";
    this.reason = reason;
  }
}

export class KeyUnavailableError extends Error {
  constructor(keyId) {
    super(`no key with id ${keyId}`);
    this.name = "KeyUnavailableError";
    this.keyId = keyId;
  }
}

export class TooLongError extends Error {
  constructor(length, maxChars, maxPlaintextBytes) {
    super(
      `word is ${length} chars, limit is ${maxChars}; shorten the text to at most ${maxPlaintextBytes} bytes`,
    );
    this.name = "TooLongError";
    this.length = length;
    this.maxChars = maxChars;
    this.maxPlaintextBytes = maxPlaintextBytes;
  }
}

export class KeyError extends Error {}

export function generateKey() {
  return randomBytes(KEY_BYTES);
}

export function parseKey(value) {
  if (Buffer.isBuffer(value)) {
    if (value.length !== KEY_BYTES) throw new KeyError("key must be 32 bytes");
    return Buffer.from(value);
  }
  if (typeof value !== "string") throw new KeyError("key must be a hex or custom string");
  let text = value.trim();
  const quote = text[0];
  if ((quote === '"' || quote === "'") && text.length > 1 && text.endsWith(quote)) {
    text = text.slice(1, -1).trim();
  }
  if (text.startsWith("ENCWORD_KEY=")) text = text.slice("ENCWORD_KEY=".length).trim();
  if (/^[0-9a-fA-F]{64}$/.test(text)) return Buffer.from(text, "hex");
  try {
    const bytes = decodeBase64(text);
    if (bytes.length === KEY_BYTES) return bytes;
  } catch {}
  throw new KeyError(
    `key must be 64 hex chars or a 43-char custom key (got ${text.length} chars). Run "npm run keygen" and copy its ENCWORD_KEY=... line into .env`,
  );
}

export function formatKey(key) {
  return parseKey(key).toString("hex");
}

function keyIdOf(id) {
  const n = Number(id);
  if (!Number.isInteger(n) || n < 1 || n > 255) {
    throw new KeyError("key id must be an integer from 1 to 255");
  }
  return n;
}

function ringEntries(ring) {
  if (ring == null) return [];
  if (ring instanceof Map) return [...ring.entries()];
  if (Array.isArray(ring)) {
    return ring.map((entry) => [entry.id, entry.key]);
  }
  return Object.entries(ring);
}

function findKey(ring, id) {
  for (const [rawId, rawKey] of ringEntries(ring)) {
    if (keyIdOf(rawId) === id) return parseKey(rawKey);
  }
  return null;
}

function sealFor(key, body) {
  return createHmac("sha256", key).update(body).digest().subarray(0, SEAL_BYTES);
}

function aadFor(version, keyId) {
  const prefix = version === LEGACY_VERSION ? LEGACY_AAD_PREFIX : AAD_PREFIX;
  return Buffer.concat([prefix, Buffer.from([version, keyId])]);
}

function derive(key, info) {
  return Buffer.from(
    hkdfSync("sha256", key, HKDF_SALT, Buffer.from(info, "ascii"), KEY_BYTES),
  );
}

function subkeysFor(key) {
  return {
    chachaKey: derive(key, "encword/v2/chacha20-poly1305"),
    aesKey: derive(key, "encword/v2/aes-256-gcm"),
    macKey: derive(key, "encword/v2/hmac-sha256-signature"),
    nonceKey: derive(key, "encword/v2/aes-nonce"),
  };
}

function aesNonceFor(subkeys, nonce) {
  return createHmac("sha256", subkeys.nonceKey)
    .update(Buffer.concat([Buffer.from("encword/v2/aes-nonce", "ascii"), nonce]))
    .digest()
    .subarray(0, NONCE_BYTES);
}

function signatureFor(subkeys, body) {
  return createHmac("sha256", subkeys.macKey)
    .update(body)
    .digest()
    .subarray(0, SIGNATURE_BYTES);
}

export function tokenLengthFor(plaintextBytes) {
  const bodyBytes = OVERHEAD_BYTES + plaintextBytes;
  const bodyChars = Math.ceil((bodyBytes * 4) / 3);
  return bodyChars + SIGNATURE_CHARS + TERMINATOR.length;
}

export function maxPlaintextBytes(maxChars) {
  const budget = maxChars - SIGNATURE_CHARS - TERMINATOR.length;
  if (budget < 0) return -1;
  const bodyBytes = Math.floor((budget * 3) / 4);
  return bodyBytes - OVERHEAD_BYTES;
}

function encryptV2(data, activeKey, id) {
  const subkeys = subkeysFor(activeKey);
  const nonce = randomBytes(NONCE_BYTES);
  const aad = Buffer.concat([aadFor(VERSION, id), nonce]);

  const chacha = createCipheriv("chacha20-poly1305", subkeys.chachaKey, nonce, {
    authTagLength: TAG_BYTES,
  });
  chacha.setAAD(aad);
  const inner = Buffer.concat([chacha.update(data), chacha.final()]);
  const innerTag = chacha.getAuthTag();
  const innerBlob = Buffer.concat([inner, innerTag]);

  const aes = createCipheriv(
    "aes-256-gcm",
    subkeys.aesKey,
    aesNonceFor(subkeys, nonce),
    { authTagLength: TAG_BYTES },
  );
  aes.setAAD(aad);
  const outer = Buffer.concat([aes.update(innerBlob), aes.final()]);
  const outerTag = aes.getAuthTag();

  const body = Buffer.concat([
    Buffer.from([VERSION, id]),
    nonce,
    outer,
    outerTag,
  ]);
  const signature = signatureFor(subkeys, body);
  return (
    encodeBase64(body) +
    encodeBase64(signature) +
    TERMINATOR
  );
}

export function encrypt(plaintext, options = {}) {
  const { key, ring, keyId = 1, maxChars = DEFAULT_MAX_CHARS } = options;
  const activeRing = ring ?? (key === undefined ? {} : { 1: parseKey(key) });
  const id = keyIdOf(keyId);
  const activeKey = findKey(activeRing, id);
  if (!activeKey) throw new KeyUnavailableError(id);

  const data = Buffer.isBuffer(plaintext)
    ? plaintext
    : Buffer.from(String(plaintext), "utf8");
  if (typeof maxChars === "number") {
    const limit = maxPlaintextBytes(maxChars);
    if (data.length > limit) {
      throw new TooLongError(
        tokenLengthFor(data.length),
        maxChars,
        Math.max(0, limit),
      );
    }
  }
  return encryptV2(data, activeKey, id);
}

function decryptV1(core, activeRing) {
  if (core.length < 3) throw new TamperedError("too short");
  const bodyText = core.slice(0, -3);
  const sealText = core.slice(-3);

  let body;
  let seal;
  try {
    body = decodeBase64(bodyText);
    seal = decodeSeal(sealText);
  } catch {
    throw new TamperedError("bad character or framing");
  }
  if (body.length < V1_OVERHEAD_BYTES) throw new TamperedError("truncated body");

  const keyId = body[1];
  const activeKey = findKey(activeRing, keyId);
  if (!activeKey) throw new KeyUnavailableError(keyId);

  const expectedSeal = sealFor(activeKey, body);
  if (!timingSafeEqual(expectedSeal, seal)) {
    throw new TamperedError("tail seal does not match");
  }

  const nonce = body.subarray(HEADER_BYTES, HEADER_BYTES + NONCE_BYTES);
  const tag = body.subarray(body.length - TAG_BYTES);
  const ciphertext = body.subarray(
    HEADER_BYTES + NONCE_BYTES,
    body.length - TAG_BYTES,
  );

  try {
    const decipher = createDecipheriv(
      "chacha20-poly1305",
      activeKey,
      nonce,
      { authTagLength: TAG_BYTES },
    );
    decipher.setAAD(aadFor(LEGACY_VERSION, keyId));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString(
      "utf8",
    );
  } catch {
    throw new TamperedError("authentication failed");
  }
}

function decryptV2(core, activeRing) {
  if (core.length <= SIGNATURE_CHARS) throw new TamperedError("too short");
  const bodyText = core.slice(0, -SIGNATURE_CHARS);
  const signatureText = core.slice(-SIGNATURE_CHARS);

  let body;
  let signature;
  try {
    body = decodeBase64(bodyText);
    signature = decodeBase64(signatureText);
  } catch {
    throw new TamperedError("bad character or framing");
  }
  if (body.length < OVERHEAD_BYTES) throw new TamperedError("truncated body");
  if (signature.length !== SIGNATURE_BYTES) {
    throw new TamperedError("bad signature length");
  }

  const keyId = body[1];
  const activeKey = findKey(activeRing, keyId);
  if (!activeKey) throw new KeyUnavailableError(keyId);

  const subkeys = subkeysFor(activeKey);
  const expectedSignature = signatureFor(subkeys, body);
  if (!timingSafeEqual(expectedSignature, signature)) {
    throw new TamperedError("signature does not match");
  }

  const nonce = body.subarray(HEADER_BYTES, HEADER_BYTES + NONCE_BYTES);
  const outerTag = body.subarray(body.length - TAG_BYTES);
  const outer = body.subarray(HEADER_BYTES + NONCE_BYTES, body.length - TAG_BYTES);
  const aad = Buffer.concat([aadFor(VERSION, keyId), nonce]);

  let innerBlob;
  try {
    const aes = createDecipheriv(
      "aes-256-gcm",
      subkeys.aesKey,
      aesNonceFor(subkeys, nonce),
      { authTagLength: TAG_BYTES },
    );
    aes.setAAD(aad);
    aes.setAuthTag(outerTag);
    innerBlob = Buffer.concat([aes.update(outer), aes.final()]);
  } catch {
    throw new TamperedError("outer layer authentication failed");
  }
  if (innerBlob.length < TAG_BYTES) throw new TamperedError("truncated inner layer");

  const innerTag = innerBlob.subarray(innerBlob.length - TAG_BYTES);
  const inner = innerBlob.subarray(0, innerBlob.length - TAG_BYTES);
  try {
    const chacha = createDecipheriv(
      "chacha20-poly1305",
      subkeys.chachaKey,
      nonce,
      { authTagLength: TAG_BYTES },
    );
    chacha.setAAD(aad);
    chacha.setAuthTag(innerTag);
    return Buffer.concat([chacha.update(inner), chacha.final()]).toString("utf8");
  } catch {
    throw new TamperedError("inner layer authentication failed");
  }
}

export function decrypt(token, options = {}) {
  const { key, ring } = options;
  const activeRing = ring ?? (key ? { 1: key } : null);
  if (typeof token !== "string") throw new TamperedError("not a string");
  if (!token.endsWith(TERMINATOR)) throw new TamperedError("missing ??? tail");

  const core = token.slice(0, -TERMINATOR.length);
  if (core.length < 2) throw new TamperedError("too short");

  const first = ALPHABET.indexOf(core[0]);
  const second = ALPHABET.indexOf(core[1]);
  if (first !== 0 || second < 0) throw new TamperedError("unsupported version");
  const version = second >>> 4;

  if (version === LEGACY_VERSION) return decryptV1(core, activeRing);
  if (version === VERSION) return decryptV2(core, activeRing);
  throw new TamperedError("unsupported version");
}

export function isTampered(error) {
  return error instanceof TamperedError;
}
