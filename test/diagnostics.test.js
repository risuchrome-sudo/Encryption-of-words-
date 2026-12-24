import test from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  BotDiagnostics,
  acquireInstanceLock,
  attachClientDiagnostics,
  attachInternalGatewayDiagnostics,
  diagnoseIncident,
  scanBotProcesses,
} from "../src/diagnostics.js";
import { handleInteraction } from "../src/bot.js";

function createDiagnostics(overrides = {}) {
  const logs = [];
  const clock = { now: 1_000_000, mono: 1_000_000, cpuMs: 0 };
  const diagnostics = new BotDiagnostics({
    now: () => clock.now,
    monotonic: () => clock.mono,
    cpuUsage: () => ({ user: clock.cpuMs * 1000, system: 0 }),
    uptime: () => 12.5,
    info: (line) => logs.push(line),
    warn: (line) => logs.push(line),
    logThrottleMs: 0,
    ...overrides,
  });
  return { diagnostics, logs, clock };
}

function interactionAt(now, { commandName = "encrypt", ageMs = 0 } = {}) {
  return {
    id: "sensitive-interaction-id",
    commandName,
    createdTimestamp: now - ageMs,
  };
}

test("a low-CPU event-loop stall is classified as process suspension, not network instability", () => {
  const { diagnostics, logs, clock } = createDiagnostics();
  diagnostics.sampleEventLoop(clock.now, clock.mono);
  clock.now += 7000;
  clock.mono += 7000;
  clock.cpuMs += 5;
  diagnostics.sampleEventLoop(clock.now, clock.mono);
  diagnostics.recordInteractionArrival(
    interactionAt(clock.now, { ageMs: 7461 }),
    clock.now,
  );
  const text = logs.join("\n");
  assert.match(text, /\[diag \d{4}-\d{2}-\d{2}T.*Z up=12\.5s pid=\d+\]/);
  assert.match(text, /diagnosis trigger=late-interaction primary=process-suspension confidence=high/);
  assert.match(text, /process CPU used 5 ms/);
  assert.doesNotMatch(text, /sensitive-interaction-id/);
  diagnostics.stop();
});

test("a high-CPU event-loop stall is classified as event-loop blocking", () => {
  const { diagnostics, logs, clock } = createDiagnostics();
  diagnostics.sampleEventLoop(clock.now, clock.mono);
  clock.now += 5000;
  clock.mono += 5000;
  clock.cpuMs += 4500;
  diagnostics.sampleEventLoop(clock.now, clock.mono);
  const result = diagnostics.recordInteractionArrival(
    interactionAt(clock.now, { ageMs: 4500 }),
    clock.now,
  );
  assert.equal(result.primary, "event-loop-blocked");
  assert.equal(result.confidence, "high");
  assert.match(logs.join("\n"), /event loop was blocked for about 4000 ms/);
  diagnostics.stop();
});

test("gateway reconnect and resume evidence is classified as network instability when the loop is healthy", () => {
  const { diagnostics, logs, clock } = createDiagnostics();
  diagnostics.sampleEventLoop(clock.now, clock.mono);
  diagnostics.recordGateway("reconnecting", { shardId: 0 });
  diagnostics.recordGateway("resume", { shardId: 0, replayedEvents: 3 });
  clock.now += 100;
  clock.mono += 100;
  const result = diagnostics.recordInteractionArrival(
    interactionAt(clock.now, { ageMs: 3500 }),
    clock.now,
  );
  assert.equal(result.primary, "network-instability");
  assert.equal(result.confidence, "high");
  const text = logs.join("\n");
  assert.match(text, /gateway shard 0 started reconnecting/);
  assert.match(text, /resumed and replayed 3 events/);
  diagnostics.stop();
});

test("a local instance lock detects a second bot process and ignores the token in its file", () => {
  const dir = mkdtempSync(join(tmpdir(), "encword-lock-"));
  const token = "super-secret-token-value";
  try {
    const first = acquireInstanceLock(token, { lockDir: dir });
    assert.equal(first.owner, true);
    const second = acquireInstanceLock(token, { lockDir: dir, pid: process.pid + 1 });
    assert.equal(second.duplicate, true);
    assert.equal(second.ownerPid, process.pid);
    const lockText = readFileSync(first.path, "utf8");
    assert.doesNotMatch(lockText, /super-secret-token-value/);
    assert.match(lockText, new RegExp(`"pid":${process.pid}`));

    const { diagnostics } = createDiagnostics({ pid: process.pid + 1 });
    diagnostics.recordInstanceLock(second);
    const result = diagnostics.diagnose({ kind: "duplicate-lock" });
    assert.equal(result.primary, "possible-duplicate-instance");
    assert.equal(result.confidence, "high");
    assert.match(
      result.evidence.join("\n"),
      new RegExp(`another process owns this bot's local instance lock \\(PID ${process.pid}\\)`),
    );
    diagnostics.stop();

    first.release();
    const third = acquireInstanceLock(token, { lockDir: dir });
    assert.equal(third.owner, true);
    third.release();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("fresh 10062 rejections with clean local evidence point to a possible duplicate or invalidated token", () => {
  const { diagnostics, logs, clock } = createDiagnostics();
  diagnostics.sampleEventLoop(clock.now, clock.mono);
  const interaction = interactionAt(clock.now, { ageMs: 25 });
  const first = diagnostics.recordAckOutcome(interaction, {
    outcome: "failed",
    ackLatencyMs: 18,
    error: { code: 10062, message: "Unknown interaction" },
  });
  assert.equal(first.primary, "possible-duplicate-instance");
  assert.equal(first.confidence, "medium");
  const second = diagnostics.recordAckOutcome(interaction, {
    outcome: "failed",
    ackLatencyMs: 20,
    error: { code: 10062, message: "Unknown interaction" },
  });
  assert.equal(second.primary, "possible-duplicate-instance");
  assert.equal(second.confidence, "high");
  const text = logs.join("\n");
  assert.match(text, /a fresh interaction was rejected while local evidence stayed clean/);
  assert.match(text, /no local duplicate was proven/);
  diagnostics.stop();
});

test("diagnostic error messages redact token-like and hex-key-like values", () => {
  const { diagnostics, logs } = createDiagnostics();
  const token = "MTAxMDEwMTAxMDEwMTAxMDEwMQ.Gabcde.abcdefghijklmnopqrstuvwxyz0123456789ABCD";
  const keyHex = "0123456789abcdef".repeat(4);
  diagnostics.recordAckOutcome(interactionAt(1_000_000, { ageMs: 10 }), {
    outcome: "failed",
    ackLatencyMs: 5,
    error: { code: 10062, message: `Unknown interaction token=${token} key:${keyHex}` },
  });
  const text = logs.join("\n");
  assert.ok(!text.includes(token));
  assert.ok(!text.includes(keyHex));
  assert.match(text, /\[redacted/);
  diagnostics.stop();
});

test("diagnostics never throw when logging fails", () => {
  const diagnostics = new BotDiagnostics({
    now: () => 1_000_000,
    monotonic: () => 1_000_000,
    cpuUsage: () => ({ user: 0, system: 0 }),
    uptime: () => 1,
    info: () => {
      throw new Error("logger down");
    },
    warn: () => {
      throw new Error("logger down");
    },
  });
  assert.doesNotThrow(() => {
    diagnostics.recordInteractionArrival(interactionAt(1_000_000, { ageMs: 4000 }), 1_000_000);
    diagnostics.recordAckOutcome(interactionAt(1_000_000, { ageMs: 10 }), {
      outcome: "failed",
      ackLatencyMs: 5,
      error: new Error("Unknown interaction"),
    });
    diagnostics.recordGateway("reconnecting", { shardId: 0 });
    diagnostics.noteDuplicateScan({ supported: true, pids: [123] });
  });
  diagnostics.stop();
});

test("arrival sampling does not reset the periodic event-loop baseline", () => {
  const { diagnostics, clock } = createDiagnostics();
  diagnostics.sampleEventLoop(clock.now, clock.mono);
  clock.now += 500;
  clock.mono += 500;
  diagnostics.recordInteractionArrival(interactionAt(clock.now, { ageMs: 100 }), clock.now);
  clock.now += 1500;
  clock.mono += 1500;
  diagnostics.sampleEventLoop(clock.now, clock.mono);
  assert.equal(diagnostics.eventLoop.maxLagMs, 1000);
  diagnostics.stop();
});

test("heartbeat acknowledgements record latency and internal gateway hooks attach", () => {
  const { diagnostics, logs, clock } = createDiagnostics();
  const manager = new EventEmitter();
  const client = new EventEmitter();
  client.ws = { _ws: manager };
  assert.equal(attachInternalGatewayDiagnostics(client, diagnostics), true);
  assert.equal(attachClientDiagnostics(client, diagnostics), true);
  manager.emit("heartbeat", {
    shardId: 0,
    ackAt: clock.now,
    heartbeatAt: clock.now - 123,
    latency: 123,
  });
  manager.emit("closed", { shardId: 0, code: 1006 });
  client.emit("shardReconnecting", 0);
  client.emit("shardResume", 0, 7);
  const text = logs.join("\n");
  assert.match(text, /heartbeat event=ack shard=0 latencyMs=123/);
  assert.match(text, /gateway event=websocket-closed shard=0 code=1006/);
  assert.match(text, /gateway event=reconnecting shard=0/);
  assert.match(text, /gateway event=resume shard=0 replayed=7/);
  diagnostics.stop();
});

test("/proc scan finds other bot.js processes but skips unrelated and self processes", () => {
  const dir = mkdtempSync(join(tmpdir(), "encword-proc-"));
  try {
    for (const [pid, cmdline] of [
      ["101", "node\0src/bot.js\0"],
      ["102", "node\0src/other.js\0"],
      ["103", "node\0/tmp/clone/src/bot.js\0"],
    ]) {
      mkdirSync(join(dir, pid));
      writeFileSync(join(dir, pid, "cmdline"), cmdline);
    }
    const result = scanBotProcesses({ selfPid: 101, procDir: dir });
    assert.equal(result.supported, true);
    assert.deepEqual(result.pids, [103]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("pure classifier returns unclassified when there is no local evidence", () => {
  const result = diagnoseIncident(
    {
      now: 1_000_000,
      pid: 1,
      eventLoop: { anomalies: [] },
      gateway: { anomalies: [] },
      interactions: { recent: [] },
      duplicates: { lockOwnerPid: null, otherPids: [], scanSupported: true },
    },
    { kind: "late-interaction", ageMs: 4000 },
  );
  assert.equal(result.primary, "unclassified");
  assert.equal(result.confidence, "none");
  assert.match(result.evidence.join("\n"), /interaction arrived 4000 ms old/);
  assert.match(result.evidence.join("\n"), /no local event-loop stall, gateway anomaly or duplicate evidence/);
});

test("handleInteraction records one failed acknowledgement and never retries an expired interaction", async () => {
  const logs = [];
  const diagnostics = new BotDiagnostics({
    info: (line) => logs.push(line),
    warn: (line) => logs.push(line),
  });
  let calls = 0;
  const interaction = {
    id: "sensitive-interaction-id",
    commandName: "encrypt",
    createdTimestamp: Date.now() - 10,
    isChatInputCommand: () => true,
    deferReply: async () => {
      calls += 1;
      throw Object.assign(new Error("Unknown interaction"), { code: 10062 });
    },
  };
  try {
    await assert.doesNotReject(handleInteraction(interaction, diagnostics));
  } finally {
    diagnostics.stop();
  }
  assert.equal(calls, 1);
  assert.equal(diagnostics.interactions.counts.arrived, 1);
  assert.equal(diagnostics.interactions.counts.failed, 1);
  assert.match(logs.join("\n"), /interaction event=ack command=encrypt outcome=failed/);
  assert.doesNotMatch(logs.join("\n"), /sensitive-interaction-id/);
});
