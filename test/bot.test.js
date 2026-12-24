import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateKey, formatKey, parseKey, encrypt, decrypt, KeyError } from "../src/crypto.js";
import { loadEnv } from "../src/env.js";
import { handleInteraction, registerCommands } from "../src/bot.js";

const KEY_VAR = "ENCWORD_KEY";
const PREFIX = `${"ENCWORD"}_${"KEY"}=`;
const ENV_KEYS = [KEY_VAR, "ENCWORD_KEY_2", "ENCWORD_KEY_ID", "ENCWORD_ACTIVE_KEY_ID"];
let savedEnv;

test.beforeEach(() => {
  savedEnv = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));
});
test.afterEach(() => {
  for (const k of ENV_KEYS) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
});

class FakeInteraction {
  constructor(commandName, options = {}, { ageMs = 0 } = {}) {
    this.commandName = commandName;
    this.id = "1234567890";
    this.createdTimestamp = Date.now() - ageMs;
    this.options = {
      getString: (name) => options[name],
      getInteger: (name) => options[name] ?? null,
    };
    this.deferred = false;
    this.replied = false;
    this.calls = [];
    this.deferError = null;
    this.editError = null;
  }
  isChatInputCommand() {
    return true;
  }
  async deferReply(opts) {
    this.calls.push(["deferReply", opts]);
    if (this.deferError) throw this.deferError;
    this.deferred = true;
  }
  async reply(opts) {
    this.calls.push(["reply", opts]);
    this.replied = true;
  }
  async editReply(opts) {
    this.calls.push(["editReply", opts]);
    if (this.editError) throw this.editError;
    this.replied = true;
  }
  async followUp(opts) {
    this.calls.push(["followUp", opts]);
    this.replied = true;
  }
}

test("npm keygen script prints a key accepted by the strict parser", () => {
  const run = spawnSync(process.execPath, ["src/cli.js", "keygen"], { encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
  const lines = run.stdout.trim().split("\n");
  assert.equal(lines.length, 1);
  assert.ok(lines[0].startsWith(PREFIX));
  const keyText = lines[0].slice(PREFIX.length);
  assert.match(keyText, /^[0-9a-f]{64}$/);
  const key = parseKey(keyText);
  assert.equal(key.length, 32);
  const word = encrypt("hello", { key });
  assert.equal(decrypt(word, { key }), "hello");
});

test("parseKey keeps strict 32-byte validation and normalizes wrappers only", () => {
  const hex = formatKey(generateKey());
  assert.equal(parseKey(hex).length, 32);
  assert.equal(parseKey(`"${hex}"`).length, 32);
  assert.equal(parseKey(`${PREFIX}${hex}`).length, 32);
  assert.throws(() => parseKey(`${hex}0`), KeyError);
});

test("parseKey rejects invalid keys without substituting one", () => {
  const hex = formatKey(generateKey()).slice(0, 63);
  assert.throws(() => parseKey(hex), KeyError);
  assert.throws(() => parseKey("***"), KeyError);
  assert.throws(() => parseKey(`${PREFIX}***`), KeyError);
});

test("encrypt defers first, then edits the reply exactly once", async () => {
  const key = formatKey(generateKey());
  process.env[KEY_VAR] = key;
  const interaction = new FakeInteraction("encrypt", { text: "hello world" });
  await handleInteraction(interaction);
  assert.equal(interaction.calls[0][0], "deferReply");
  assert.equal(interaction.calls[0][1].flags, 1 << 6);
  assert.equal(interaction.calls.length, 2);
  assert.equal(interaction.calls[1][0], "editReply");
  const word = /```\n(.+)\n```/.exec(interaction.calls[1][1].content)[1];
  assert.equal(decrypt(word, { key }), "hello world");
});

test("too-long text is answered with editReply and does not throw", async () => {
  process.env[KEY_VAR] = formatKey(generateKey());
  const interaction = new FakeInteraction("encrypt", { text: "x".repeat(500), limit: 120 });
  await handleInteraction(interaction);
  assert.equal(interaction.calls[0][0], "deferReply");
  assert.equal(interaction.calls.length, 2);
  assert.equal(interaction.calls[1][0], "editReply");
  assert.match(interaction.calls[1][1].content, /Too long/);
});

test("invalid key is reported in the reply and does not crash", async () => {
  process.env[KEY_VAR] = "***";
  const interaction = new FakeInteraction("encrypt", { text: "hi" });
  await handleInteraction(interaction);
  assert.equal(interaction.calls.length, 2);
  assert.equal(interaction.calls[1][0], "editReply");
  assert.match(interaction.calls[1][1].content, /encryption key is invalid/);
});

test("decrypt reports tampering with editReply", async () => {
  const key = formatKey(generateKey());
  process.env[KEY_VAR] = key;
  const word = encrypt("secret", { key });
  const tampered = word.slice(0, 5) + (word[5] === "A" ? "B" : "A") + word.slice(6);
  const interaction = new FakeInteraction("decrypt", { word: tampered });
  await handleInteraction(interaction);
  assert.equal(interaction.calls.length, 2);
  assert.equal(interaction.calls[1][0], "editReply");
  assert.match(interaction.calls[1][1].content, /Tampered or invalid word/);
});

test("an expired interaction (deferReply fails) is logged without a second reply", async () => {
  process.env[KEY_VAR] = formatKey(generateKey());
  const interaction = new FakeInteraction("encrypt", { text: "hi" });
  interaction.deferError = new Error("Unknown interaction");
  await handleInteraction(interaction);
  assert.deepEqual(interaction.calls.map((c) => c[0]), ["deferReply"]);
});

test("unexpected handler errors get one error edit and never throw", async () => {
  process.env[KEY_VAR] = formatKey(generateKey());
  const interaction = new FakeInteraction("encrypt", {});
  interaction.options.getString = () => {
    throw new Error("boom");
  };
  await handleInteraction(interaction);
  assert.deepEqual(interaction.calls.map((c) => c[0]), ["deferReply", "editReply"]);
  assert.match(interaction.calls[1][1].content, /Something went wrong/);

  const broken = new FakeInteraction("encrypt", { text: "hi" });
  broken.editError = new Error("Unknown interaction");
  await assert.doesNotReject(handleInteraction(broken));
});

function captureLogs(fn) {
  const lines = [];
  const originalError = console.error;
  const originalWarn = console.warn;
  console.error = (...args) => lines.push(args.join(" "));
  console.warn = (...args) => lines.push(args.join(" "));
  return Promise.resolve()
    .then(fn)
    .then(() => lines.join("\n"))
    .finally(() => {
      console.error = originalError;
      console.warn = originalWarn;
    });
}

test("a rejected acknowledgement on a fresh interaction names a second bot copy as the likely cause", async () => {
  process.env[KEY_VAR] = formatKey(generateKey());
  const interaction = new FakeInteraction("encrypt", { text: "hi" }, { ageMs: 100 });
  interaction.deferError = Object.assign(new Error("Unknown interaction"), { code: 10062 });
  const logs = await captureLogs(() => handleInteraction(interaction));
  assert.deepEqual(interaction.calls.map((c) => c[0]), ["deferReply"]);
  assert.match(logs, /Unknown interaction/);
  assert.match(logs, /another bot process connected with the same token/);
  assert.doesNotMatch(logs, /deadline when this process received it/);
});

test("a rejected acknowledgement on an interaction older than 3s reports late arrival, not a second copy", async () => {
  process.env[KEY_VAR] = formatKey(generateKey());
  const interaction = new FakeInteraction("encrypt", { text: "hi" }, { ageMs: 4000 });
  interaction.deferError = Object.assign(new Error("Unknown interaction"), { code: 10062 });
  const logs = await captureLogs(() => handleInteraction(interaction));
  assert.deepEqual(interaction.calls.map((c) => c[0]), ["deferReply"]);
  assert.match(logs, /arrived 4\d{3} ms late/);
  assert.match(logs, /deadline when this process received it/);
  assert.doesNotMatch(logs, /another bot process/);
});

test("an expired interaction token on the error edit is logged without throwing", async () => {
  process.env[KEY_VAR] = formatKey(generateKey());
  const interaction = new FakeInteraction("encrypt", {});
  interaction.options.getString = () => {
    throw new Error("boom");
  };
  interaction.editError = Object.assign(new Error("Unknown interaction"), { code: 10062 });
  const logs = await captureLogs(() => assert.doesNotReject(handleInteraction(interaction)));
  assert.match(logs, /could not send error reply for \/encrypt \(interaction 1234567890\): Unknown interaction/);
});

test("registerCommands reuses the client's REST manager used for interaction replies", async () => {
  const calls = [];
  const client = {
    user: { id: "123" },
    rest: { put: async (route, options) => calls.push([route, options]) },
  };
  const originalLog = console.log;
  console.log = () => {};
  try {
    await registerCommands(client);
  } finally {
    console.log = originalLog;
  }
  assert.equal(calls.length, 1);
  assert.equal(calls[0][0], "/applications/123/commands");
});

test("loadEnv fallback parses .env like Node when loadEnvFile is absent", () => {
  const dir = mkdtempSync(join(tmpdir(), "encword-env-"));
  const file = join(dir, ".env");
  writeFileSync(file, "# comment\nTEST_ENCWORD_A=abc\nTEST_ENCWORD_B='quoted value'\n");
  const original = process.loadEnvFile;
  const prevA = process.env.TEST_ENCWORD_A;
  const prevB = process.env.TEST_ENCWORD_B;
  try {
    delete process.env.TEST_ENCWORD_A;
    delete process.env.TEST_ENCWORD_B;
    process.loadEnvFile = undefined;
    loadEnv(file);
    assert.equal(process.env.TEST_ENCWORD_A, "abc");
    assert.equal(process.env.TEST_ENCWORD_B, "quoted value");
  } finally {
    process.loadEnvFile = original;
    if (prevA === undefined) delete process.env.TEST_ENCWORD_A;
    else process.env.TEST_ENCWORD_A = prevA;
    if (prevB === undefined) delete process.env.TEST_ENCWORD_B;
    else process.env.TEST_ENCWORD_B = prevB;
    rmSync(dir, { recursive: true, force: true });
  }
});
