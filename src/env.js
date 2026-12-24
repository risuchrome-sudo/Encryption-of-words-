import { readFileSync } from "node:fs";

export function loadEnv(path = ".env") {
  if (typeof process.loadEnvFile === "function") {
    try {
      process.loadEnvFile(path);
    } catch {}
    return;
  }
  let text;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    return;
  }
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const match = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
    if (!match) continue;
    const name = match[1];
    let val = match[2].trim();
    const quote = val[0];
    if ((quote === '"' || quote === "'") && val.length > 1 && val.endsWith(quote)) {
      val = val.slice(1, -1);
    } else {
      val = val.replace(/\s+#.*$/, "");
    }
    if (process.env[name] === undefined) process.env[name] = val;
  }
}
