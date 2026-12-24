import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import {
  TERMINATOR,
  encodeBase64,
  decodeBase64,
  encodeSeal,
  decodeSeal,
} from "./codec.js";

export const VERSION = 1;
export const KEY_BYTES = 32;
export const NONCE_BYTES = 12;
export const TAG_BYTES = 16;
export const SEAL_BYTES = 2;
export const HEADER_BYTES = 2;
export const OVERHEAD_BYTES = HEADER_BYTES + NONCE_BYTES + TAG_BYTES;

const AAD_PREFIX = Buffer.from("encword/v1", "ascii");
export const DEFAULT_MAX_CHARS = 1800;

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
  return Buffer.concat([AAD_PREFIX, Buffer.from([version, keyId])]);
}

export function tokenLengthFor(plaintextBytes) {
  const bodyBytes = OVERHEAD_BYTES + plaintextBytes;
  const bodyChars = Math.ceil((bodyBytes * 4) / 3);
  return bodyChars + 3 + TERMINATOR.length;
}

export function maxPlaintextBytes(maxChars) {
  const budget = maxChars - 3 - TERMINATOR.length;
  if (budget < 0) return -1;
  const bodyBytes = Math.floor((budget * 3) / 4);
  return bodyBytes - OVERHEAD_BYTES;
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

  const nonce = randomBytes(NONCE_BYTES);
  const cipher = createCipheriv("chacha20-poly1305", activeKey, nonce, {
    authTagLength: TAG_BYTES,
  });
  cipher.setAAD(aadFor(VERSION, id));
  const ciphertext = Buffer.concat([cipher.update(data), cipher.final()]);
  const tag = cipher.getAuthTag();
  const body = Buffer.concat([
    Buffer.from([VERSION, id]),
    nonce,
    ciphertext,
    tag,
  ]);
  const seal = sealFor(activeKey, body);
  return encodeBase64(body) + encodeSeal(seal) + TERMINATOR;
}

export function decrypt(token, options = {}) {
  const { key, ring } = options;
  const activeRing = ring ?? (key ? { 1: key } : null);
  if (typeof token !== "string") throw new TamperedError("not a string");
  if (!token.endsWith(TERMINATOR)) throw new TamperedError("missing ??? tail");

  const core = token.slice(0, -TERMINATOR.length);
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
  if (body.length < OVERHEAD_BYTES) throw new TamperedError("truncated body");

  const version = body[0];
  const keyId = body[1];
  if (version !== VERSION) throw new TamperedError("unsupported version");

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
    decipher.setAAD(aadFor(version, keyId));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString(
      "utf8",
    );
  } catch {
    throw new TamperedError("authentication failed");
  }
}

export function isTampered(error) {
  return error instanceof TamperedError;
}
