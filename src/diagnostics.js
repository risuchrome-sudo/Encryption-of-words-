import { createHash } from "node:crypto";
import {
  closeSync,
  openSync,
  readFileSync,
  readdirSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { clearTimeout, setTimeout } from "node:timers";

const ACK_DEADLINE_MS = 3000;
const EVENT_LOOP_INTERVAL_MS = 1000;
const EVENT_LOOP_WARN_MS = 500;
const EVENT_LOOP_SEVERE_MS = 2000;
const CLOCK_JUMP_WARN_MS = 2000;
const HEARTBEAT_SLOW_ACK_MS = 2000;
const HEARTBEAT_DEFAULT_ACK_INTERVAL_MS = 60000;
const HEARTBEAT_ACK_GRACE_MS = 15000;
const STATUS_INTERVAL_MS = 300000;
const DUPLICATE_SCAN_INTERVAL_MS = 60000;
const LOG_THROTTLE_MS = 5000;
const DIAGNOSIS_WINDOW_MS = 60000;

const DIAGNOSIS_CATEGORIES = [
  "process-suspension",
  "event-loop-blocked",
  "network-instability",
  "possible-duplicate-instance",
  "unclassified",
];

function isFiniteNumber(value) {
  return typeof value === "number" && Number.isFinite(value);
}

function clampPositiveInt(value, fallback, min, max) {
  if (!isFiniteNumber(value)) return fallback;
  return Math.min(max, Math.max(min, Math.round(value)));
}

function sanitizeErrorText(value, maxLength = 160) {
  let text = String(value ?? "").replace(/\s+/g, " ").trim();
  if (!text) return "";
  text = text
    .replace(/[A-Za-z][A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{20,}/g, "[redacted-token]")
    .replace(/\b[0-9a-f]{32,}\b/gi, "[redacted-secret]")
    .replace(/(token|authorization|key|password)\s*[=:]\s*([^\s&]+)/gi, "$1=[redacted]");
  return text.length > maxLength ? `${text.slice(0, maxLength)}…` : text;
}

function sanitizeError(error) {
  if (error === null || error === undefined) return null;
  if (typeof error === "string") return sanitizeErrorText(error);
  if (typeof error !== "object") return sanitizeErrorText(error);
  return {
    name: sanitizeErrorText(error.name, 60) || undefined,
    code: isFiniteNumber(error.code) ? error.code : sanitizeErrorText(error.code, 40) || undefined,
    message: sanitizeErrorText(error.message, 160) || undefined,
  };
}

function sanitizeCommandName(value) {
  return typeof value === "string" && /^[a-z0-9_-]{1,32}$/i.test(value) ? value : "unknown";
}

function pushBounded(array, item, limit) {
  array.push(item);
  if (array.length > limit) array.splice(0, array.length - limit);
}

function processStartTimeTicks(pid = process.pid, procDir = "/proc") {
  if (process.platform !== "linux") return null;
  try {
    const stat = readFileSync(join(procDir, String(pid), "stat"), "utf8");
    const afterComm = stat.slice(stat.lastIndexOf(")") + 2).trim().split(/\s+/);
    const value = Number(afterComm[19]); // field 22, starttime
    return Number.isFinite(value) ? value : null;
  } catch {
    return null;
  }
}

function isProcessAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

function lockOwnerMatches(record, { procDir = "/proc" } = {}) {
  const pid = Number(record?.pid);
  if (!Number.isInteger(pid) || pid <= 0) return false;
  if (!isProcessAlive(pid)) return false;
  const recorded = Number(record?.startTicks);
  if (!Number.isInteger(recorded)) return true;
  const current = processStartTimeTicks(pid, procDir);
  return current === null || current === recorded;
}

export function lockPathForToken(token, lockDir = tmpdir()) {
  const fingerprint = createHash("sha256").update(String(token ?? "")).digest("hex").slice(0, 24);
  return join(lockDir, `encword-bot-${fingerprint}.lock`);
}

export function scanBotProcesses(options = {}) {
  const selfPid = options.selfPid ?? process.pid;
  const procDir = options.procDir ?? "/proc";
  let entries;
  try {
    entries = readdirSync(procDir);
  } catch (err) {
    return { supported: false, reason: sanitizeErrorText(err?.code || err, 60), pids: [] };
  }
  const pids = [];
  for (const entry of entries) {
    const pid = Number(entry);
    if (!Number.isInteger(pid) || pid === selfPid) continue;
    let cmdline;
    try {
      cmdline = readFileSync(join(procDir, entry, "cmdline"), "utf8");
    } catch {
      continue;
    }
    const args = cmdline.split("\0").filter(Boolean);
    if (args.some((arg) => arg === "src/bot.js" || arg.endsWith("/src/bot.js"))) {
      pushBounded(pids, pid, 20);
    }
  }
  return { supported: true, pids, procDir };
}

export function acquireInstanceLock(token, options = {}) {
  const lockPath = options.lockPath ?? lockPathForToken(token, options.lockDir);
  const pid = options.pid ?? process.pid;
  const startTicks = options.startTicks ?? processStartTimeTicks(options.pid ?? process.pid, options.procDir);
  const startedAt = new Date().toISOString();

  for (let attempt = 0; attempt < 2; attempt += 1) {
    let fd;
    try {
      fd = openSync(lockPath, "wx", 0o600);
    } catch (err) {
      if (err?.code !== "EEXIST") {
        return { available: false, reason: sanitizeErrorText(err?.code || err, 60), path: lockPath };
      }
    }
    if (fd !== undefined) {
      let writeError = null;
      try {
        writeSync(
          fd,
          `${JSON.stringify({ pid, startTicks, startedAt })}\n`,
          0,
          "utf8",
        );
      } catch (err) {
        writeError = err;
      } finally {
        try {
          closeSync(fd);
        } catch {}
      }
      if (writeError) {
        return { available: false, reason: sanitizeErrorText(writeError?.code || writeError, 60), path: lockPath };
      }
      let released = false;
      const release = () => {
        if (released) return;
        released = true;
        process.removeListener("exit", release);
        try {
          const owner = JSON.parse(readFileSync(lockPath, "utf8"));
          if (Number(owner?.pid) !== pid) return;
          unlinkSync(lockPath);
        } catch {}
      };
      process.once("exit", release);
      return {
        owner: true,
        pid,
        startTicks,
        startedAt,
        path: lockPath,
        release,
      };
    }

    let owner = null;
    try {
      owner = JSON.parse(readFileSync(lockPath, "utf8"));
    } catch {}
    if (owner && Number(owner?.pid) !== pid && lockOwnerMatches(owner, { procDir: options.procDir })) {
      return {
        owner: false,
        duplicate: true,
        ownerPid: Number(owner.pid),
        ownerStartedAt: sanitizeErrorText(owner.startedAt, 40) || undefined,
        path: lockPath,
      };
    }
    try {
      unlinkSync(lockPath);
    } catch (err) {
      return { available: false, reason: sanitizeErrorText(err?.code || err, 60), path: lockPath };
    }
  }
  return { available: false, reason: "instance lock stayed busy", path: lockPath };
}

export function classifyLoopStall(gapMs, cpuMs) {
  if (!isFiniteNumber(gapMs) || gapMs <= 0) return "none";
  const busyMs = Math.max(200, gapMs * 0.5);
  const quietMs = Math.max(100, gapMs * 0.2);
  if (isFiniteNumber(cpuMs) && cpuMs >= busyMs) return "event-loop-blocked";
  if (gapMs >= EVENT_LOOP_SEVERE_MS && (!isFiniteNumber(cpuMs) || cpuMs <= quietMs)) {
    return "process-not-scheduled";
  }
  return "event-loop-delayed";
}

function describeLoopStall(anomaly) {
  if (anomaly.kind === "process-not-scheduled") {
    return `event loop was not running for about ${Math.round(anomaly.gapMs)} ms (process CPU used ${Math.round(anomaly.cpuMs)} ms) — consistent with a frozen/suspended process or an OS scheduling pause`;
  }
  if (anomaly.kind === "event-loop-blocked") {
    return `event loop was blocked for about ${Math.round(anomaly.gapMs)} ms (process CPU used ${Math.round(anomaly.cpuMs)} ms) — consistent with CPU-bound work, GC or a synchronous stall`;
  }
  return `event loop ran late by about ${Math.round(anomaly.gapMs)} ms (process CPU used ${Math.round(anomaly.cpuMs)} ms) — local delay, cause not proven`;
}

function describeGatewayAnomaly(anomaly) {
  if (anomaly.type === "heartbeat-missed") {
    return `no gateway heartbeat acknowledgement for ${Math.round(anomaly.sinceMs)} ms on shard ${anomaly.shardId}`;
  }
  if (anomaly.type === "heartbeat-slow") {
    return `gateway heartbeat acknowledgement took ${Math.round(anomaly.latencyMs)} ms on shard ${anomaly.shardId}`;
  }
  if (anomaly.type === "reconnecting") return `gateway shard ${anomaly.shardId} started reconnecting`;
  if (anomaly.type === "disconnect") {
    return `gateway shard ${anomaly.shardId} disconnected (code=${anomaly.code ?? "unknown"}, clean=${anomaly.wasClean ? "yes" : "no"})`;
  }
  if (anomaly.type === "websocket-closed") {
    return `gateway websocket closed on shard ${anomaly.shardId} (code=${anomaly.code ?? "unknown"})`;
  }
  if (anomaly.type === "resume") {
    return `gateway shard ${anomaly.shardId} resumed and replayed ${anomaly.replayedEvents ?? "unknown"} events`;
  }
  if (anomaly.type === "error") {
    return `gateway error on shard ${anomaly.shardId}: ${anomaly.error?.message || "unknown error"}`;
  }
  return `gateway event ${anomaly.type} on shard ${anomaly.shardId ?? "unknown"}`;
}

export function diagnoseIncident(snapshot, incident, options = {}) {
  const windowMs = options.windowMs ?? DIAGNOSIS_WINDOW_MS;
  const deadline = options.ackDeadlineMs ?? ACK_DEADLINE_MS;
  const now = isFiniteNumber(snapshot?.now) ? snapshot.now : Date.now();
  const cutoff = now - windowMs;
  const candidates = new Map(
    DIAGNOSIS_CATEGORIES.filter((name) => name !== "unclassified").map((name) => [
      name,
      { score: 0, evidence: [] },
    ]),
  );
  const generalEvidence = [];
  const notes = [];

  const add = (category, score, line) => {
    const candidate = candidates.get(category);
    if (!candidate) return;
    candidate.score = Math.max(candidate.score, score);
    if (line && !candidate.evidence.includes(line)) candidate.evidence.push(line);
  };

  const age = isFiniteNumber(incident?.ageMs) ? incident.ageMs : null;
  if (age !== null && age >= deadline) {
    generalEvidence.push(`interaction arrived ${Math.round(age)} ms old (deadline ${deadline} ms)`);
  } else if (incident?.kind === "ack-failed") {
    generalEvidence.push(
      `acknowledgement failed while the interaction was ${incident.fresh ? "fresh" : "already old"}`,
    );
  }

  for (const anomaly of snapshot?.eventLoop?.anomalies ?? []) {
    if (!isFiniteNumber(anomaly.at) || anomaly.at < cutoff) continue;
    if (anomaly.type === "event-loop-stall") {
      if (anomaly.kind === "process-not-scheduled") {
        add("process-suspension", anomaly.gapMs >= EVENT_LOOP_SEVERE_MS ? 5 : 3, describeLoopStall(anomaly));
      } else if (anomaly.kind === "event-loop-blocked") {
        add("event-loop-blocked", anomaly.gapMs >= 1000 ? 5 : 3, describeLoopStall(anomaly));
      } else if (anomaly.cpuMs >= anomaly.gapMs * 0.5) {
        add("event-loop-blocked", 3, describeLoopStall(anomaly));
      } else if (anomaly.gapMs >= 1000) {
        add("process-suspension", 2, describeLoopStall(anomaly));
      } else {
        generalEvidence.push(describeLoopStall(anomaly));
      }
    } else if (anomaly.type === "clock-jump-forward") {
      add(
        "process-suspension",
        3,
        `wall clock moved ${Math.round(anomaly.jumpMs)} ms ahead of the monotonic clock — deep sleep or a clock adjustment is possible`,
      );
    }
  }

  for (const anomaly of snapshot?.gateway?.anomalies ?? []) {
    if (!isFiniteNumber(anomaly.at) || anomaly.at < cutoff) continue;
    if (anomaly.type === "heartbeat-slow") {
      add("network-instability", 3, describeGatewayAnomaly(anomaly));
    } else {
      add("network-instability", 4, describeGatewayAnomaly(anomaly));
    }
  }

  const interactions = (snapshot?.interactions?.recent ?? []).filter(
    (item) => isFiniteNumber(item.at) && item.at >= cutoff,
  );
  const freshAckFailures = interactions.filter(
    (item) => item.ackOutcome === "failed" && isFiniteNumber(item.ageMs) && item.ageMs < deadline,
  );
  if (freshAckFailures.length >= 2) {
    add(
      "possible-duplicate-instance",
      4,
      `${freshAckFailures.length} fresh interactions were rejected in the last ${Math.round(windowMs / 1000)} s`,
    );
  } else if (
    freshAckFailures.length === 1 &&
    incident?.kind === "ack-failed" &&
    incident?.fresh
  ) {
    add("possible-duplicate-instance", 3, "a fresh interaction was rejected while local evidence stayed clean");
  }

  const duplicates = snapshot?.duplicates ?? {};
  if (Number.isInteger(duplicates.lockOwnerPid) && duplicates.lockOwnerPid !== snapshot?.pid) {
    add(
      "possible-duplicate-instance",
      5,
      `another process owns this bot's local instance lock (PID ${duplicates.lockOwnerPid})`,
    );
  }
  if (Array.isArray(duplicates.otherPids) && duplicates.otherPids.length > 0) {
    add(
      "possible-duplicate-instance",
      5,
      `other bot script processes are visible locally (PID ${duplicates.otherPids.join(", PID ")})`,
    );
  }

  const active = [...candidates.entries()]
    .filter(([, candidate]) => candidate.score > 0)
    .sort((a, b) => b[1].score - a[1].score || a[0].localeCompare(b[0]));

  if (age !== null && age >= deadline && active.length === 0) {
    generalEvidence.push(
      `no local event-loop stall, gateway anomaly or duplicate evidence was recorded in the ${Math.round(windowMs / 1000)} s window`,
    );
  }
  if (
    incident?.kind === "ack-failed" &&
    incident?.fresh &&
    active.length === 0 &&
    !(age !== null && age >= deadline)
  ) {
    generalEvidence.push("local event loop and gateway were clean when the rejection happened");
  }

  const primary = active[0]?.[0] ?? "unclassified";
  const bestScore = active[0]?.[1].score ?? 0;
  const confidence = bestScore >= 4 ? "high" : bestScore >= 3 ? "medium" : bestScore > 0 ? "low" : "none";

  if (candidates.get("process-suspension").score > 0 && candidates.get("network-instability").score > 0) {
    notes.push(
      "gateway symptoms can be a consequence of a paused process; the event-loop/CPU evidence is the direct local signal",
    );
  }
  if (primary === "possible-duplicate-instance" && !duplicates.lockOwnerPid && !(duplicates.otherPids ?? []).length) {
    notes.push(
      "no local duplicate was proven; a second gateway session on another device or an invalidated token is still possible",
    );
  }
  if (duplicates.scanSupported === false) {
    notes.push("local /proc duplicate scan was unavailable, so same-device detection is not complete");
  }
  if (active.length === 0) {
    notes.push("keep this evidence window; the cause may be outside this process or too short to sample");
  }

  return {
    primary,
    confidence,
    evidence: [...generalEvidence, ...active.flatMap(([, candidate]) => candidate.evidence)],
    notes,
    candidates: Object.fromEntries(
      [...candidates.entries()].map(([name, candidate]) => [name, { score: candidate.score }]),
    ),
  };
}

export class BotDiagnostics {
  constructor(options = {}) {
    const info = options.info ?? ((message) => console.log(message));
    const warn = options.warn ?? ((message) => console.warn(message));
    this.options = {
      eventLoopIntervalMs: clampPositiveInt(options.eventLoopIntervalMs, EVENT_LOOP_INTERVAL_MS, 50, 60000),
      duplicateScanIntervalMs: clampPositiveInt(options.duplicateScanIntervalMs, DUPLICATE_SCAN_INTERVAL_MS, 1000, 3600000),
      statusIntervalMs: clampPositiveInt(options.statusIntervalMs, STATUS_INTERVAL_MS, 1000, 86400000),
      recentLimit: clampPositiveInt(options.recentLimit, 50, 5, 500),
      historyLimit: clampPositiveInt(options.historyLimit, 200, 10, 2000),
      loopWarnMs: clampPositiveInt(options.loopWarnMs, EVENT_LOOP_WARN_MS, 10, 600000),
      loopSevereMs: clampPositiveInt(options.loopSevereMs, EVENT_LOOP_SEVERE_MS, 100, 600000),
      clockJumpWarnMs: clampPositiveInt(options.clockJumpWarnMs, CLOCK_JUMP_WARN_MS, 100, 600000),
      heartbeatSlowAckMs: clampPositiveInt(options.heartbeatSlowAckMs, HEARTBEAT_SLOW_ACK_MS, 10, 600000),
      heartbeatDefaultAckIntervalMs: clampPositiveInt(
        options.heartbeatDefaultAckIntervalMs,
        HEARTBEAT_DEFAULT_ACK_INTERVAL_MS,
        5000,
        600000,
      ),
      heartbeatAckGraceMs: clampPositiveInt(options.heartbeatAckGraceMs, HEARTBEAT_ACK_GRACE_MS, 1000, 600000),
      ackDeadlineMs: clampPositiveInt(options.ackDeadlineMs, ACK_DEADLINE_MS, 100, 600000),
      diagnosisWindowMs: clampPositiveInt(options.diagnosisWindowMs, DIAGNOSIS_WINDOW_MS, 1000, 3600000),
      logThrottleMs: clampPositiveInt(options.logThrottleMs, LOG_THROTTLE_MS, 0, 3600000),
    };
    this.info = (message) => {
      try {
        info(message);
      } catch {}
    };
    this.warn = (message) => {
      try {
        warn(message);
      } catch {}
    };
    this.now = options.now ?? Date.now;
    this.monotonic = options.monotonic ?? (() => performance.now());
    this.cpuUsage = options.cpuUsage ?? (() => process.cpuUsage());
    this.uptime = options.uptime ?? (() => process.uptime());
    this.pid = options.pid ?? process.pid;
    this.startedAtMs = this.now();
    this.destroyed = false;
    this.loopTimer = null;
    this.pollTickCount = 0;
    this.lastLogAt = new Map();
    this.history = [];
    this.eventLoop = {
      lastAt: null,
      lastWall: null,
      lastMono: null,
      lastCpu: null,
      maxLagMs: 0,
      anomalies: [],
    };
    this.gateway = {
      counters: { reconnects: 0, disconnects: 0, resumes: 0, missedAcks: 0, slowAcks: 0 },
      shards: new Map(),
      anomalies: [],
    };
    this.interactions = {
      counts: { arrived: 0, acknowledged: 0, failed: 0, late: 0 },
      recent: [],
    };
    this.duplicates = {
      lockOwnerPid: null,
      otherPids: [],
      lastScanAt: null,
      scanSupported: null,
      scanReason: null,
    };
  }

  logEvent(level, type, fields = {}) {
    if (this.destroyed) return;
    try {
      const at = this.now();
      const detail = Object.entries(fields)
        .filter(([, value]) => value !== undefined && value !== null && value !== "")
        .map(([name, value]) => `${name}=${String(value)}`)
        .join(" ");
      const line = `[diag ${new Date(at).toISOString()} up=${Number(this.uptime()).toFixed(1)}s pid=${this.pid}] ${type}${detail ? ` ${detail}` : ""}`;
      (level === "warn" ? this.warn : this.info)(line);
      pushBounded(this.history, { type, at, fields }, this.options.historyLimit);
    } catch {}
  }

  shouldLog(type, intervalMs = this.options.logThrottleMs) {
    if (intervalMs <= 0) return true;
    const at = this.now();
    const last = this.lastLogAt.get(type) ?? -Infinity;
    if (at - last < intervalMs) return false;
    this.lastLogAt.set(type, at);
    return true;
  }

  start() {
    if (this.loopTimer) return false;
    try {
      this.sampleEventLoop();
      const interval = this.options.eventLoopIntervalMs;
      this.loopTimer = setInterval(() => {
        try {
          this.poll();
        } catch {}
      }, interval);
      this.loopTimer?.unref?.();
      return true;
    } catch {
      this.loopTimer = null;
      return false;
    }
  }

  stop() {
    this.destroyed = true;
    if (this.loopTimer) {
      clearInterval(this.loopTimer);
      this.loopTimer = null;
    }
    for (const shard of this.gateway.shards.values()) {
      if (shard.ackTimer) clearTimeout(shard.ackTimer);
      shard.ackTimer = null;
    }
  }

  poll() {
    this.sampleEventLoop();
    this.pollTickCount += 1;
    const interval = this.options.eventLoopIntervalMs;
    const scanEvery = Math.max(1, Math.round(this.options.duplicateScanIntervalMs / interval));
    const statusEvery = Math.max(1, Math.round(this.options.statusIntervalMs / interval));
    if (this.pollTickCount % scanEvery === 0) this.scanForDuplicateProcesses();
    if (this.pollTickCount % statusEvery === 0) this.writeStatus();
  }

  sampleEventLoop(nowMs = this.now(), monoMs = this.monotonic(), { advanceBaseline = true } = {}) {
    try {
      const cpu = this.cpuUsage();
      const cpuMs = ((Number(cpu?.user) || 0) + (Number(cpu?.system) || 0)) / 1000;
      const loop = this.eventLoop;
      if (loop.lastAt === null) {
        loop.lastAt = nowMs;
        loop.lastWall = nowMs;
        loop.lastMono = monoMs;
        loop.lastCpu = cpuMs;
        return { at: nowMs, lagMs: 0, cpuMs: 0, wallDeltaMs: 0, clockJumpMs: 0 };
      }
      const elapsedMonoMs = monoMs - loop.lastMono;
      const lagMs = elapsedMonoMs - this.options.eventLoopIntervalMs;
      const wallDeltaMs = nowMs - loop.lastAt;
      const cpuDeltaMs = cpuMs - loop.lastCpu;
      const clockJumpMs = wallDeltaMs - elapsedMonoMs;
      const sample = {
        at: nowMs,
        elapsedMonoMs,
        gapMs: Math.max(0, lagMs),
        cpuMs: Math.max(0, cpuDeltaMs),
        wallDeltaMs,
        clockJumpMs,
      };
      let anomalyRecorded = false;
      if (sample.gapMs >= this.options.loopWarnMs) {
        anomalyRecorded = true;
        const kind = classifyLoopStall(sample.gapMs, sample.cpuMs);
        const anomaly = { type: "event-loop-stall", at: nowMs, gapMs: sample.gapMs, cpuMs: sample.cpuMs, kind };
        pushBounded(loop.anomalies, anomaly, this.options.recentLimit);
        loop.maxLagMs = Math.max(loop.maxLagMs, sample.gapMs);
        if (this.shouldLog(`event-loop:${kind}`)) {
          this.logEvent("warn", "event-loop", {
            result: kind,
            gapMs: Math.round(sample.gapMs),
            cpuUsedMs: Math.round(sample.cpuMs),
          });
        }
      }
      if (sample.clockJumpMs >= this.options.clockJumpWarnMs) {
        anomalyRecorded = true;
        if (this.shouldLog("clock-jump")) {
          const anomaly = {
            type: "clock-jump-forward",
            at: nowMs,
            jumpMs: sample.clockJumpMs,
            monotonicMs: sample.elapsedMonoMs,
          };
          pushBounded(loop.anomalies, anomaly, this.options.recentLimit);
          this.logEvent("warn", "clock", {
            result: "wall-ahead-of-monotonic",
            jumpMs: Math.round(sample.clockJumpMs),
            monotonicDeltaMs: Math.round(sample.elapsedMonoMs),
          });
        }
      }
      if (advanceBaseline || anomalyRecorded) {
        loop.lastAt = nowMs;
        loop.lastWall = nowMs;
        loop.lastMono = monoMs;
        loop.lastCpu = cpuMs;
      }
      return sample;
    } catch {
      return { at: nowMs, gapMs: 0, cpuMs: 0, wallDeltaMs: 0, clockJumpMs: 0 };
    }
  }

  scanForDuplicateProcesses() {
    try {
      const result = scanBotProcesses({ selfPid: this.pid });
      this.noteDuplicateScan(result);
      return result;
    } catch (err) {
      this.noteDuplicateScan({ supported: false, reason: sanitizeErrorText(err, 60), pids: [] });
      return { supported: false, reason: "scan threw", pids: [] };
    }
  }

  noteDuplicateScan(result) {
    try {
      this.duplicates.lastScanAt = this.now();
      this.duplicates.scanSupported = Boolean(result?.supported);
      this.duplicates.scanReason = result?.supported ? null : result?.reason ?? "unavailable";
      this.duplicates.otherPids = Array.isArray(result?.pids) ? result.pids : [];
      if (!result?.supported) {
        if (this.shouldLog("duplicate-scan-unavailable", 300000)) {
          this.logEvent("info", "duplicates", { scan: "unavailable", reason: this.duplicates.scanReason });
        }
        return result;
      }
      if (this.duplicates.otherPids.length > 0) {
        this.logEvent("warn", "duplicates", {
          result: "other-bot-processes",
          pids: this.duplicates.otherPids.join(","),
        });
        this.diagnose({ kind: "duplicate-processes" });
      }
      return result;
    } catch {
      return result;
    }
  }

  recordInstanceLock(lock) {
    try {
      if (!lock) return lock;
      if (lock.duplicate && Number(lock.ownerPid) !== this.pid) {
        this.duplicates.lockOwnerPid = Number(lock.ownerPid);
        this.logEvent("warn", "duplicates", {
          result: "local-instance-lock-owner",
          ownerPid: lock.ownerPid,
        });
        this.diagnose({ kind: "duplicate-lock" });
      } else if (lock.owner) {
        this.logEvent("info", "duplicates", { result: "instance-lock-owned", pid: this.pid });
      } else if (lock.available === false) {
        this.logEvent("info", "duplicates", { result: "instance-lock-unavailable", reason: lock.reason });
      }
      return lock;
    } catch {
      return lock;
    }
  }

  recordGateway(kind, fields = {}) {
    try {
      const at = this.now();
      const shardId = isFiniteNumber(fields.shardId) ? fields.shardId : fields.shardId ?? "unknown";
      const counters = this.gateway.counters;
      let level = "info";
      if (kind === "ready") {
        this.shardState(shardId).state = "ready";
        this.armHeartbeatWatchdog(shardId);
      } else if (kind === "reconnecting") {
        counters.reconnects += 1;
        this.shardState(shardId).state = "reconnecting";
        this.clearHeartbeatTimer(shardId);
        level = "warn";
        pushBounded(this.gateway.anomalies, { type: "reconnecting", at, shardId }, this.options.recentLimit);
      } else if (kind === "disconnect") {
        counters.disconnects += 1;
        this.shardState(shardId).state = "disconnected";
        this.clearHeartbeatTimer(shardId);
        level = "warn";
        pushBounded(
          this.gateway.anomalies,
          { type: "disconnect", at, shardId, code: fields.code, wasClean: fields.wasClean },
          this.options.recentLimit,
        );
      } else if (kind === "websocket-closed") {
        this.shardState(shardId).state = "closed";
        this.clearHeartbeatTimer(shardId);
        level = "warn";
        pushBounded(
          this.gateway.anomalies,
          { type: "websocket-closed", at, shardId, code: fields.code },
          this.options.recentLimit,
        );
      } else if (kind === "resume") {
        counters.resumes += 1;
        this.shardState(shardId).state = "ready";
        level = "warn";
        pushBounded(
          this.gateway.anomalies,
          { type: "resume", at, shardId, replayedEvents: fields.replayedEvents },
          this.options.recentLimit,
        );
        this.armHeartbeatWatchdog(shardId);
      } else if (kind === "heartbeat-missed") {
        counters.missedAcks += 1;
        this.shardState(shardId).state = "unanswered-heartbeat";
        level = "warn";
        pushBounded(
          this.gateway.anomalies,
          { type: "heartbeat-missed", at, shardId, sinceMs: fields.sinceMs },
          this.options.recentLimit,
        );
      } else if (kind === "error") {
        level = "warn";
        const error = sanitizeError(fields.error);
        pushBounded(
          this.gateway.anomalies,
          { type: "error", at, shardId, error },
          this.options.recentLimit,
        );
        this.logEvent(level, "gateway", {
          event: kind,
          shard: shardId,
          errorName: error?.name,
          errorCode: error?.code,
          error: error?.message,
        });
        return;
      }
      const anomalyKinds = new Set(["reconnecting", "disconnect", "websocket-closed", "resume", "heartbeat-missed"]);
      this.logEvent(level, "gateway", {
        event: kind,
        shard: shardId,
        code: fields.code,
        clean: fields.wasClean === undefined ? undefined : fields.wasClean ? "yes" : "no",
        replayed: fields.replayedEvents,
        sinceMs: fields.sinceMs,
      });
      if (anomalyKinds.has(kind) && kind === "heartbeat-missed") {
        this.diagnose({
          kind: "heartbeat-missed",
          shardId,
          sinceMs: fields.sinceMs,
        });
      }
    } catch {}
  }

  recordHeartbeatAck(payload = {}) {
    try {
      const at = this.now();
      const shardId = isFiniteNumber(payload.shardId) ? payload.shardId : payload.shardId ?? "unknown";
      const shard = this.shardState(shardId);
      const ackAt = isFiniteNumber(payload.ackAt) ? payload.ackAt : at;
      const sentAt = isFiniteNumber(payload.heartbeatAt) ? payload.heartbeatAt : undefined;
      const latencyMs = isFiniteNumber(payload.latency)
        ? payload.latency
        : isFiniteNumber(payload.latencyMs)
          ? payload.latencyMs
          : isFiniteNumber(sentAt)
            ? ackAt - sentAt
            : null;
      const intervalMs = isFiniteNumber(shard.lastAckAt) ? ackAt - shard.lastAckAt : null;
      shard.lastAckAt = ackAt;
      shard.lastLatencyMs = latencyMs;
      this.clearHeartbeatTimer(shardId);
      this.logEvent("info", "heartbeat", {
        event: "ack",
        shard: shardId,
        latencyMs: isFiniteNumber(latencyMs) ? Math.max(0, Math.round(latencyMs)) : undefined,
        intervalMs: isFiniteNumber(intervalMs) ? Math.max(0, Math.round(intervalMs)) : undefined,
      });
      if (isFiniteNumber(latencyMs) && latencyMs >= this.options.heartbeatSlowAckMs) {
        this.gateway.counters.slowAcks += 1;
        pushBounded(
          this.gateway.anomalies,
          { type: "heartbeat-slow", at, shardId, latencyMs },
          this.options.recentLimit,
        );
        if (this.shouldLog("heartbeat-slow")) {
          this.logEvent("warn", "heartbeat", {
            event: "slow-ack",
            shard: shardId,
            latencyMs: Math.round(latencyMs),
          });
        }
      }
      this.armHeartbeatWatchdog(shardId, intervalMs);
      return { latencyMs, intervalMs };
    } catch {
      return null;
    }
  }

  shardState(shardId) {
    const key = String(shardId);
    let shard = this.gateway.shards.get(key);
    if (!shard) {
      shard = { state: "unknown", lastAckAt: null, lastLatencyMs: null, expectedAckIntervalMs: null, ackTimer: null };
      this.gateway.shards.set(key, shard);
    }
    return shard;
  }

  clearHeartbeatTimer(shardId) {
    const shard = this.shardState(shardId);
    if (shard.ackTimer) clearTimeout(shard.ackTimer);
    shard.ackTimer = null;
  }

  armHeartbeatWatchdog(shardId, observedIntervalMs = null) {
    try {
      this.clearHeartbeatTimer(shardId);
      const shard = this.shardState(shardId);
      const observed = isFiniteNumber(observedIntervalMs)
        ? clampPositiveInt(observedIntervalMs, 0, 1000, 600000)
        : null;
      if (observed) shard.expectedAckIntervalMs = observed;
      const interval = shard.expectedAckIntervalMs ?? this.options.heartbeatDefaultAckIntervalMs;
      const timeout = interval + this.options.heartbeatAckGraceMs;
      const timer = setTimeout(() => {
        try {
          const state = this.shardState(shardId);
          if (["disconnected", "closed", "reconnecting"].includes(state.state)) return;
          const sinceMs = isFiniteNumber(state.lastAckAt) ? this.now() - state.lastAckAt : null;
          this.recordGateway("heartbeat-missed", { shardId, sinceMs, expectedAckMs: interval });
        } catch {}
      }, timeout);
      timer?.unref?.();
      shard.ackTimer = timer;
    } catch {}
  }

  recordInteractionArrival(interaction, receivedAt = this.now()) {
    try {
      const created = Number(interaction?.createdTimestamp);
      const ageMs = Number.isFinite(created) ? receivedAt - created : null;
      const commandName = sanitizeCommandName(interaction?.commandName);
      this.sampleEventLoop(receivedAt, undefined, { advanceBaseline: false });
      const late = ageMs !== null && ageMs >= this.options.ackDeadlineMs;
      this.interactions.counts.arrived += 1;
      if (late) this.interactions.counts.late += 1;
      pushBounded(
        this.interactions.recent,
        { type: "arrival", at: receivedAt, ageMs, commandName },
        this.options.recentLimit,
      );
      this.logEvent("info", "interaction", {
        event: "arrival",
        command: commandName,
        ageMs: ageMs === null ? undefined : Math.round(ageMs),
        status: ageMs === null ? "age-unknown" : late ? "late" : "fresh",
      });
      if (late) {
        return this.diagnose({ kind: "late-interaction", commandName, ageMs, receivedAt });
      }
      return { kind: "arrival", ageMs, commandName, late: false };
    } catch {
      return { kind: "arrival", ageMs: null, commandName: "unknown", late: false };
    }
  }

  recordAckOutcome(interaction, outcome = {}) {
    try {
      const at = this.now();
      const created = Number(interaction?.createdTimestamp);
      const ageMs = Number.isFinite(created) ? at - created : null;
      const commandName = sanitizeCommandName(interaction?.commandName);
      const ackLatencyMs = isFiniteNumber(outcome.ackLatencyMs) ? Math.max(0, outcome.ackLatencyMs) : null;
      const success = outcome.outcome === "acknowledged";
      const error = sanitizeError(outcome.error);
      this.interactions.counts[success ? "acknowledged" : "failed"] += 1;
      pushBounded(
        this.interactions.recent,
        {
          type: "ack",
          at,
          ageMs,
          commandName,
          ackOutcome: success ? "acknowledged" : "failed",
          ackLatencyMs,
          errorCode: error?.code,
        },
        this.options.recentLimit,
      );
      this.logEvent(success ? "info" : "warn", "interaction", {
        event: "ack",
        command: commandName,
        outcome: success ? "acknowledged" : "failed",
        ackLatencyMs: ackLatencyMs === null ? undefined : Math.round(ackLatencyMs),
        ageAtOutcomeMs: ageMs === null ? undefined : Math.round(ageMs),
        errorCode: error?.code,
        error: error?.message,
      });
      if (!success) {
        return this.diagnose({
          kind: "ack-failed",
          commandName,
          ageMs,
          fresh: ageMs === null ? false : ageMs < this.options.ackDeadlineMs,
          ackLatencyMs,
          errorCode: error?.code,
        });
      }
      return { kind: "ack", success: true, ackLatencyMs, ageMs };
    } catch {
      return null;
    }
  }

  getSnapshot() {
    const now = this.now();
    return {
      now,
      pid: this.pid,
      uptimeSeconds: this.uptime(),
      eventLoop: {
        maxLagMs: this.eventLoop.maxLagMs,
        anomalies: [...this.eventLoop.anomalies],
      },
      gateway: {
        counters: { ...this.gateway.counters },
        anomalies: [...this.gateway.anomalies],
      },
      interactions: {
        counts: { ...this.interactions.counts },
        recent: [...this.interactions.recent],
      },
      duplicates: { ...this.duplicates },
    };
  }

  diagnose(incident = {}) {
    try {
      const snapshot = this.getSnapshot();
      const result = diagnoseIncident(snapshot, incident, {
        windowMs: this.options.diagnosisWindowMs,
        ackDeadlineMs: this.options.ackDeadlineMs,
      });
      const level = result.primary === "unclassified" ? "info" : "warn";
      this.logEvent(level, "diagnosis", {
        trigger: sanitizeCommandName(String(incident.kind ?? "unspecified")),
        primary: result.primary,
        confidence: result.confidence,
      });
      for (const line of result.evidence) this.logEvent(level, "evidence", { detail: line });
      for (const line of result.notes) this.logEvent(level, "note", { detail: line });
      return result;
    } catch {
      return {
        primary: "unclassified",
        confidence: "none",
        evidence: [],
        notes: ["diagnosis failed and was suppressed"],
      };
    }
  }

  writeStatus() {
    try {
      const counters = this.gateway.counters;
      const interactionCounts = this.interactions.counts;
      const shards = [...this.gateway.shards.values()];
      const lastLatency = shards.map((shard) => shard.lastLatencyMs).find(isFiniteNumber);
      const duplicates = this.duplicates.lockOwnerPid
        ? `lock-owner-pid=${this.duplicates.lockOwnerPid}`
        : this.duplicates.otherPids.length > 0
          ? `other-pids=${this.duplicates.otherPids.join(",")}`
          : this.duplicates.scanSupported
            ? "none-detected"
            : "unknown";
      this.logEvent("info", "status", {
        uptime: `${Number(this.uptime()).toFixed(1)}s`,
        duplicates,
        loopMaxLagMs: Math.round(this.eventLoop.maxLagMs),
        reconnects: counters.reconnects,
        disconnects: counters.disconnects,
        resumes: counters.resumes,
        missedAcks: counters.missedAcks,
        slowAcks: counters.slowAcks,
        heartbeatLatencyMs: isFiniteNumber(lastLatency) ? Math.round(lastLatency) : undefined,
        interactions: `${interactionCounts.arrived}/${interactionCounts.acknowledged}/${interactionCounts.failed}/${interactionCounts.late}`,
      });
    } catch {}
  }
}

export function attachClientDiagnostics(client, diagnostics) {
  try {
    if (!client?.on || !diagnostics) return false;
    client.on("shardReady", (shardId) => diagnostics.recordGateway("ready", { shardId }));
    client.on("shardReconnecting", (shardId) => diagnostics.recordGateway("reconnecting", { shardId }));
    client.on("shardDisconnect", (event, shardId) => {
      diagnostics.recordGateway("disconnect", {
        shardId,
        code: event?.code,
        wasClean: event?.wasClean,
      });
    });
    client.on("shardResume", (shardId, replayedEvents) => {
      diagnostics.recordGateway("resume", { shardId, replayedEvents });
    });
    client.on("shardError", (error, shardId) => {
      diagnostics.recordGateway("error", { shardId, error });
    });
    return true;
  } catch {
    return false;
  }
}

export function attachInternalGatewayDiagnostics(client, diagnostics) {
  try {
    const manager = client?.ws?._ws;
    if (!manager?.on || !diagnostics) return false;
    manager.on("heartbeat", (payload) => diagnostics.recordHeartbeatAck(payload));
    manager.on("closed", (payload) => {
      diagnostics.recordGateway("websocket-closed", {
        shardId: payload?.shardId,
        code: payload?.code,
      });
    });
    manager.on("hello", (payload) => diagnostics.recordGateway("hello", { shardId: payload?.shardId }));
    manager.on("resumed", (payload) => diagnostics.recordGateway("internal-resumed", { shardId: payload?.shardId }));
    manager.on("error", (payload) => {
      diagnostics.recordGateway("error", { shardId: payload?.shardId, error: payload?.error });
    });
    return true;
  } catch {
    return false;
  }
}

export const DIAGNOSTICS_CONSTANTS = {
  ACK_DEADLINE_MS,
  EVENT_LOOP_INTERVAL_MS,
  EVENT_LOOP_WARN_MS,
  EVENT_LOOP_SEVERE_MS,
  HEARTBEAT_SLOW_ACK_MS,
  DIAGNOSIS_WINDOW_MS,
};
