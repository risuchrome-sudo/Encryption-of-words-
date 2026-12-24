#!/usr/bin/env node
import {
  encrypt,
  decrypt,
  generateKey,
  formatKey,
  parseKey,
  TamperedError,
  TooLongError,
  KeyUnavailableError,
  DEFAULT_MAX_CHARS,
} from "./crypto.js";
import { TERMINATOR } from "./codec.js";
import { loadEnv } from "./env.js";

loadEnv();

function loadKeyring() {
  const ring = {};
  if (process.env.ENCWORD_KEY) {
    ring[Number(process.env.ENCWORD_KEY_ID || 1)] = process.env.ENCWORD_KEY;
  }
  if (process.env.ENCWORD_KEY_2) ring[2] = process.env.ENCWORD_KEY_2;
  return ring;
}

function usage() {
  console.log(`encword - compact tamper-evident encrypted words

Commands:
  keygen
      Print a new random 32-byte key. Put it in .env as ENCWORD_KEY=...
  encrypt <text> [--limit N]
      Encrypt text into a word ending with ${TERMINATOR}.
  decrypt <word>
      Decrypt a word and verify it was not changed (exit code 1 if tampered).
  demo
      Encrypt and decrypt a sample sentence using a throwaway key.

Environment:
  ENCWORD_KEY        hex or custom-encoded 32-byte key (id 1 by default)
  ENCWORD_KEY_ID     key id for ENCWORD_KEY (default 1)
  ENCWORD_KEY_2      optional second key (id 2) for rotation
  ENCWORD_ACTIVE_KEY_ID  key id used for encrypting (default 1)`);
}

async function main() {
  const [command, ...args] = process.argv.slice(2);
  if (!command || command === "help" || command === "--help" || command === "-h") {
    usage();
    return 0;
  }
  if (command === "keygen") {
    const key = generateKey();
    const hex = formatKey(key);
    if (!parseKey(hex).equals(key)) {
      console.error("Key generation self-check failed.");
      return 1;
    }
    console.log(`ENCWORD_KEY=${hex}`);
    return 0;
  }
  if (command === "demo") {
    const key = generateKey();
    const text = "hello, this is my secret word";
    const word = encrypt(text, { key });
    console.log(`text:  ${text}`);
    console.log(`word:  ${word}`);
    console.log(`check: ${decrypt(word, { key }) === text ? "ok" : "FAILED"}`);
    return 0;
  }
  if (command === "encrypt") {
    let limit = DEFAULT_MAX_CHARS;
    const rest = [];
    for (let i = 0; i < args.length; i++) {
      if (args[i] === "--limit") limit = Number(args[++i]);
      else rest.push(args[i]);
    }
    const text = rest.join(" ");
    if (!text) {
      console.error("Usage: encrypt <text> [--limit N]");
      return 2;
    }
    const ring = loadKeyring();
    try {
      console.log(encrypt(text, { ring, keyId: Number(process.env.ENCWORD_ACTIVE_KEY_ID || 1), maxChars: limit }));
      return 0;
    } catch (err) {
      if (err instanceof TooLongError) {
        console.error(`Too long: word would be ${err.length} chars, limit is ${err.maxChars}. Remove some text (max ${err.maxPlaintextBytes} bytes).`);
        return 1;
      }
      if (err instanceof KeyUnavailableError) {
        console.error(`No key with id ${err.keyId}. Set ENCWORD_KEY (see npm run keygen).`);
        return 1;
      }
      throw err;
    }
  }
  if (command === "decrypt") {
    const word = args.join(" ").trim();
    if (!word) {
      console.error("Usage: decrypt <word>");
      return 2;
    }
    try {
      console.log(decrypt(word, { ring: loadKeyring() }));
      return 0;
    } catch (err) {
      if (err instanceof TamperedError) {
        console.error(`Tampered or invalid word (${err.reason}).`);
        return 1;
      }
      if (err instanceof KeyUnavailableError) {
        console.error(`No key with id ${err.keyId}. Set ENCWORD_KEY (see npm run keygen).`);
        return 1;
      }
      throw err;
    }
  }
  console.error(`Unknown command: ${command}\n`);
  usage();
  return 2;
}

process.exitCode = await main();
