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
  DEFAULT_MAX_CHARS,
  maxPlaintextBytes,
} from "./crypto.js";

try {
  process.loadEnvFile();
} catch {}

const MIN_LIMIT = 120;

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

function reply(interaction, content) {
  return interaction.reply({
    content,
    flags: MessageFlags.Ephemeral,
    allowedMentions: { parse: [] },
  });
}

async function handleEncrypt(interaction) {
  const ring = loadKeyring();
  if (Object.keys(ring).length === 0) {
    await reply(
      interaction,
      "No encryption key is set on the bot. Run `npm run keygen` and put the key in `.env` as `ENCWORD_KEY`.",
    );
    return;
  }
  const text = interaction.options.getString("text", true);
  const maxChars = interaction.options.getInteger("limit") ?? config.maxChars;
  try {
    const word = encrypt(text, { ring, keyId: activeKeyId(), maxChars });
    await reply(
      interaction,
      `Encrypted word (only you can see this):\n\`\`\`\n${word}\n\`\`\``,
    );
  } catch (err) {
    if (err instanceof TooLongError) {
      const limit = maxPlaintextBytes(maxChars);
      const textBytes = Buffer.byteLength(text, "utf8");
      const removeAtLeast = textBytes - limit;
      await reply(
        interaction,
        `Too long: the word would be ${err.length} chars but the limit is ${maxChars}. Remove at least ${removeAtLeast} characters from your text (or raise \`limit\` up to ${DEFAULT_MAX_CHARS}).`,
      );
      return;
    }
    if (err instanceof KeyUnavailableError) {
      await reply(interaction, "The active encryption key is not configured on the bot.");
      return;
    }
    throw err;
  }
}

async function handleDecrypt(interaction) {
  const ring = loadKeyring();
  if (Object.keys(ring).length === 0) {
    await reply(
      interaction,
      "No encryption key is set on the bot. Run `npm run keygen` and put the key in `.env` as `ENCWORD_KEY`.",
    );
    return;
  }
  const word = interaction.options.getString("word", true).trim();
  try {
    const text = decrypt(word, { ring });
    await reply(
      interaction,
      `Decrypted (only you can see this):\n\`\`\`\n${text}\n\`\`\``,
    );
  } catch (err) {
    if (err instanceof TamperedError) {
      await reply(
        interaction,
        "Tampered or invalid word: it does not end with the exact `???` tail, or a character was removed, changed or re-added. A similar-looking word cannot carry the same payload.",
      );
      return;
    }
    if (err instanceof KeyUnavailableError) {
      await reply(
        interaction,
        `Cannot check this word: the bot has no key with id ${err.keyId}.`,
      );
      return;
    }
    throw err;
  }
}

const client = new Client({ intents: [GatewayIntentBits.Guilds] });

client.once("clientReady", async () => {
  console.log(`Logged in as ${client.user.tag}`);
  const rest = new REST({ version: "10" }).setToken(config.token);
  const route = config.guildId
    ? Routes.applicationGuildCommands(client.user.id, config.guildId)
    : Routes.applicationCommands(client.user.id);
  await rest.put(route, { body: commands });
  console.log(
    config.guildId
      ? `Slash commands registered in guild ${config.guildId}`
      : "Global slash commands registered (may take up to an hour to appear)",
  );
});

client.on("interactionCreate", async (interaction) => {
  if (!interaction.isChatInputCommand()) return;
  try {
    if (interaction.commandName === "encrypt") await handleEncrypt(interaction);
    else if (interaction.commandName === "decrypt") await handleDecrypt(interaction);
  } catch (err) {
    console.error(`command ${interaction.commandName} failed: ${err.message}`);
    const body = "Something went wrong on the bot side. Nothing was logged except this error.";
    if (interaction.deferred || interaction.replied) {
      await interaction.followUp({ content: body, flags: MessageFlags.Ephemeral });
    } else {
      await reply(interaction, body);
    }
  }
});

if (!config.token || config.token === "Token") {
  console.error(
    "Bot token is not set. Open config.js and replace Token(\"Token\") with your real token.",
  );
  process.exit(1);
}

await client.login(config.token);
