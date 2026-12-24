import { pathToFileURL } from "node:url";
import {
  Client,
  GatewayIntentBits,
  REST,
  Routes,
  SlashCommandBuilder,
  MessageFlags,
} from "discord.js";
import { config } from "../config.js";
import {
  encrypt,
  decrypt,
  TamperedError,
  TooLongError,
  KeyUnavailableError,
  KeyError,
  DEFAULT_MAX_CHARS,
  maxPlaintextBytes,
} from "./crypto.js";
import {
  BotDiagnostics,
  acquireInstanceLock,
  attachClientDiagnostics,
  attachInternalGatewayDiagnostics,
  scanBotProcesses,
} from "./diagnostics.js";

const MIN_LIMIT = 120;
const EPHEMERAL = { parse: [] };
const ACK_DEADLINE_MS = 3000;

function interactionAgeMs(interaction, now = Date.now()) {
  return Number.isFinite(interaction?.createdTimestamp) ? now - interaction.createdTimestamp : null;
}

function loadKeyring() {
  const ring = {};
  if (process.env.ENCWORD_KEY) {
    ring[Number(process.env.ENCWORD_KEY_ID || 1)] = process.env.ENCWORD_KEY;
  }
  if (process.env.ENCWORD_KEY_2) ring[2] = process.env.ENCWORD_KEY_2;
  return ring;
}

function activeKeyId() {
  return Number(process.env.ENCWORD_ACTIVE_KEY_ID || 1);
}

const commands = [
  new SlashCommandBuilder()
    .setName("encrypt")
    .setDescription("Make a tamper-evident encrypted word (only you can see it)")
    .addStringOption((opt) =>
      opt
        .setName("text")
        .setDescription("The text to encrypt")
        .setRequired(true)
        .setMaxLength(4000),
    )
    .addIntegerOption((opt) =>
      opt
        .setName("limit")
        .setDescription("Maximum length of the encrypted word (default 1800)")
        .setMinValue(MIN_LIMIT)
        .setMaxValue(DEFAULT_MAX_CHARS),
    ),
  new SlashCommandBuilder()
    .setName("decrypt")
    .setDescription("Decrypt a word made by this bot (only you can see the result)")
    .addStringOption((opt) =>
      opt
        .setName("word")
        .setDescription("The encrypted word, ending with ???")
        .setRequired(true)
        .setMaxLength(2000),
    ),
].map((cmd) => cmd.toJSON());

function respond(interaction, content) {
  const payload = { content, allowedMentions: EPHEMERAL };
  if (interaction.deferred || interaction.replied) {
    return interaction.editReply(payload);
  }
  return interaction.reply({ ...payload, flags: MessageFlags.Ephemeral });
}

function keyErrorText(err) {
  return `The bot's encryption key is invalid (${err.message}). Fix ENCWORD_KEY in .env, then restart the bot.`;
}

async function handleEncrypt(interaction) {
  const ring = loadKeyring();
  if (Object.keys(ring).length === 0) {
    await respond(
      interaction,
      "No encryption key is set on the bot. Run `npm run keygen` and put the key in `.env` as `ENCWORD_KEY`.",
    );
    return;
  }
  const text = interaction.options.getString("text", true);
  const maxChars = interaction.options.getInteger("limit") ?? config.maxChars;
  try {
    const word = encrypt(text, { ring, keyId: activeKeyId(), maxChars });
    await respond(
      interaction,
      `Encrypted word (only you can see this):\n\`\`\`\n${word}\n\`\`\``,
    );
  } catch (err) {
    if (err instanceof TooLongError) {
      const limit = maxPlaintextBytes(maxChars);
      const textBytes = Buffer.byteLength(text, "utf8");
      const removeAtLeast = textBytes - limit;
      await respond(
        interaction,
        `Too long: the word would be ${err.length} chars but the limit is ${maxChars}. Remove at least ${removeAtLeast} characters from your text (or raise \`limit\` up to ${DEFAULT_MAX_CHARS}).`,
      );
      return;
    }
    if (err instanceof KeyUnavailableError) {
      await respond(interaction, "The active encryption key is not configured on the bot.");
      return;
    }
    if (err instanceof KeyError) {
      await respond(interaction, keyErrorText(err));
      return;
    }
    throw err;
  }
}

async function handleDecrypt(interaction) {
  const ring = loadKeyring();
  if (Object.keys(ring).length === 0) {
    await respond(
      interaction,
      "No encryption key is set on the bot. Run `npm run keygen` and put the key in `.env` as `ENCWORD_KEY`.",
    );
    return;
  }
  const word = interaction.options.getString("word", true).trim();
  try {
    const text = decrypt(word, { ring });
    await respond(
      interaction,
      `Decrypted (only you can see this):\n\`\`\`\n${text}\n\`\`\``,
    );
  } catch (err) {
    if (err instanceof TamperedError) {
      await respond(
        interaction,
        "Tampered or invalid word: it does not end with the exact `???` tail, or a character was removed, changed or re-added. A similar-looking word cannot carry the same payload.",
      );
      return;
    }
    if (err instanceof KeyUnavailableError) {
      await respond(
        interaction,
        `Cannot check this word: the bot has no key with id ${err.keyId}.`,
      );
      return;
    }
    if (err instanceof KeyError) {
      await respond(interaction, keyErrorText(err));
      return;
    }
    throw err;
  }
}

async function handleInteraction(interaction, diagnostics = null) {
  if (!interaction.isChatInputCommand()) return;
  const name = interaction.commandName;
  const receivedAt = Date.now();
  const ageMs = interactionAgeMs(interaction, receivedAt);
  if (diagnostics) diagnostics.recordInteractionArrival(interaction, receivedAt);
  if (ageMs !== null && ageMs >= ACK_DEADLINE_MS) {
    console.warn(
      `/${name} interaction ${interaction.id} arrived ${ageMs} ms late (Discord's acknowledgement deadline is ${ACK_DEADLINE_MS} ms). ` +
        "The bot process or device was paused, offline, or the gateway network stalled.",
    );
  }
  try {
    await interaction.deferReply({ flags: MessageFlags.Ephemeral });
    if (diagnostics) {
      diagnostics.recordAckOutcome(interaction, {
        outcome: "acknowledged",
        ackLatencyMs: Date.now() - receivedAt,
      });
    }
  } catch (err) {
    if (diagnostics) {
      diagnostics.recordAckOutcome(interaction, {
        outcome: "failed",
        ackLatencyMs: Date.now() - receivedAt,
        error: err,
      });
    }
    const ageText = ageMs === null ? "age unknown" : `${ageMs} ms old when received`;
    const cause =
      ageMs !== null && ageMs >= ACK_DEADLINE_MS
        ? `it was already older than Discord's ${ACK_DEADLINE_MS} ms deadline when this process received it, so the device or bot process was paused or the gateway connection stalled`
        : `it was only ${ageText}, so another bot process connected with the same token most likely acknowledged it first, or the token was invalidated`;
    console.error(
      `could not acknowledge /${name} (interaction ${interaction.id}, PID ${process.pid}): ${err?.message || err} — ${cause}. ` +
        "Only one copy of the bot can run per token; stop any other running copy and run the command again.",
    );
    return;
  }
  try {
    if (name === "encrypt") await handleEncrypt(interaction);
    else if (name === "decrypt") await handleDecrypt(interaction);
    else await respond(interaction, "Unknown command.");
  } catch (err) {
    console.error(`command /${name} failed: ${err?.stack || err}`);
    try {
      await respond(
        interaction,
        "Something went wrong on the bot side. Check the bot's console log for details.",
      );
    } catch (replyErr) {
      console.error(
        `could not send error reply for /${name} (interaction ${interaction.id}): ${replyErr?.message || replyErr}. ` +
          "The interaction token likely expired or was invalidated before the reply was sent.",
      );
    }
  }
}

async function registerCommands(client) {
  const rest = client.rest ?? new REST({ version: "10" }).setToken(config.token);
  const route = config.guildId
    ? Routes.applicationGuildCommands(client.user.id, config.guildId)
    : Routes.applicationCommands(client.user.id);
  await rest.put(route, { body: commands });
  console.log(
    config.guildId
      ? `Slash commands registered in guild ${config.guildId}`
      : "Global slash commands registered (may take up to an hour to appear)",
  );
}

async function main() {
  if (!config.token || config.token === "Token") {
    console.error(
      "Bot token is not set. Put ENCWORD_TOKEN=... in .env, or replace Token(\"Token\") in config.js.",
    );
    process.exit(1);
  }
  const diagnostics = new BotDiagnostics();
  diagnostics.start();
  try {
    diagnostics.recordInstanceLock(acquireInstanceLock(config.token));
  } catch (err) {
    console.warn(`instance lock unavailable: ${err?.code || err?.message || err}`);
  }
  try {
    diagnostics.noteDuplicateScan(scanBotProcesses());
  } catch (err) {
    console.warn(`duplicate process scan failed: ${err?.code || err?.message || err}`);
  }
  const client = new Client({ intents: [GatewayIntentBits.Guilds] });
  client.on("error", (err) => console.error(`discord client error: ${err?.message || err}`));
  attachClientDiagnostics(client, diagnostics);
  let internalGatewayDiagnosticsAttached = false;
  const attachInternalGateway = () => {
    if (internalGatewayDiagnosticsAttached) return true;
    internalGatewayDiagnosticsAttached = attachInternalGatewayDiagnostics(client, diagnostics);
    return internalGatewayDiagnosticsAttached;
  };
  client.once("clientReady", async () => {
    attachInternalGateway();
    console.log(`Logged in as ${client.user.tag}`);
    try {
      await registerCommands(client);
    } catch (err) {
      console.error(`could not register slash commands: ${err?.message || err}`);
    }
  });
  client.on("interactionCreate", (interaction) => {
    handleInteraction(interaction, diagnostics).catch((err) => {
      console.error(`unhandled interaction error: ${err?.stack || err}`);
    });
  });
  try {
    await client.login(config.token);
  } catch (err) {
    console.error(`Discord login failed: ${err?.message || err}`);
    diagnostics.stop();
    process.exit(1);
  }
  attachInternalGateway();
  process.once("exit", () => diagnostics.stop());
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main();
}

export {
  commands,
  loadKeyring,
  respond,
  handleEncrypt,
  handleDecrypt,
  handleInteraction,
  registerCommands,
  main,
};
