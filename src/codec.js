export const ALPHABET =
  "7N$BG-uhYp6oEew2ZgRPKlatySJDI9nXQsijLfHc8Tb0rvVxMCOWzFmk4q51Ad3U";

export const TERMINATOR = "???";

const SEAL_BYTES = 2;
export const SEAL_CHARS = 3;

const VALUE = new Map([...ALPHABET].map((ch, i) => [ch, i]));

export class CodecError extends Error {}

export function encodeBase64(bytes) {
  let out = "";
  const full = bytes.length - (bytes.length % 3);
  for (let i = 0; i < full; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out +=
      ALPHABET[(n >>> 18) & 63] +
      ALPHABET[(n >>> 12) & 63] +
      ALPHABET[(n >>> 6) & 63] +
      ALPHABET[n & 63];
  }
  const rem = bytes.length - full;
  if (rem === 1) {
    const n = bytes[full] << 16;
    out += ALPHABET[(n >>> 18) & 63] + ALPHABET[(n >>> 12) & 63];
  } else if (rem === 2) {
    const n = (bytes[full] << 16) | (bytes[full + 1] << 8);
    out +=
      ALPHABET[(n >>> 18) & 63] +
      ALPHABET[(n >>> 12) & 63] +
      ALPHABET[(n >>> 6) & 63];
  }
  return out;
}

export function decodeBase64(text) {
  if (typeof text !== "string") throw new CodecError("not a string");
  if (text.length % 4 === 1) throw new CodecError("bad length");
  const out = [];
  const full = text.length - (text.length % 4);
  for (let i = 0; i < full; i += 4) {
    const a = VALUE.get(text[i]);
    const b = VALUE.get(text[i + 1]);
    const c = VALUE.get(text[i + 2]);
    const d = VALUE.get(text[i + 3]);
    if (a === undefined || b === undefined || c === undefined || d === undefined) {
      throw new CodecError("bad character");
    }
    const n = (a << 18) | (b << 12) | (c << 6) | d;
    out.push((n >>> 16) & 255, (n >>> 8) & 255, n & 255);
  }
  const rem = text.length - full;
  if (rem === 2) {
    const a = VALUE.get(text[full]);
    const b = VALUE.get(text[full + 1]);
    if (a === undefined || b === undefined) throw new CodecError("bad character");
    if ((b & 15) !== 0) throw new CodecError("non-canonical tail");
    out.push(((a << 2) | (b >>> 4)) & 255);
  } else if (rem === 3) {
    const a = VALUE.get(text[full]);
    const b = VALUE.get(text[full + 1]);
    const c = VALUE.get(text[full + 2]);
    if (a === undefined || b === undefined || c === undefined) {
      throw new CodecError("bad character");
    }
    if ((c & 3) !== 0) throw new CodecError("non-canonical tail");
    const n = (a << 12) | (b << 6) | c;
    out.push((n >>> 10) & 255, (n >>> 2) & 255);
  }
  return Buffer.from(out);
}

export function encodeSeal(bytes) {
  if (bytes.length !== SEAL_BYTES) throw new CodecError("seal must be 2 bytes");
  const b0 = bytes[0];
  const b1 = bytes[1];
  return (
    ALPHABET[b0 >>> 2] +
    ALPHABET[((b0 & 3) << 4) | (b1 >>> 4)] +
    ALPHABET[(b1 & 15) << 2]
  );
}

export function decodeSeal(text) {
  if (typeof text !== "string" || text.length !== SEAL_CHARS) {
    throw new CodecError("bad seal length");
  }
  const c0 = VALUE.get(text[0]);
  const c1 = VALUE.get(text[1]);
  const c2 = VALUE.get(text[2]);
  if (c0 === undefined || c1 === undefined || c2 === undefined) {
    throw new CodecError("bad seal character");
  }
  if ((c2 & 3) !== 0) throw new CodecError("non-canonical seal");
  const v = (c0 << 12) | (c1 << 6) | c2;
  const b0 = (v >>> 10) & 255;
  const b1 = (v >>> 2) & 255;
  return Buffer.from([b0, b1]);
}
