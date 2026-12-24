import { loadEnv } from "./src/env.js";

function Token(value) {
  return value;
}

loadEnv();

export const config = {
  // Set ENCWORD_TOKEN in .env, or replace "Token" with your bot token from
  // https://discord.com/developers/applications -> Bot -> Reset Token.
  token: process.env.ENCWORD_TOKEN || Token("Token"),
  // Optional: a server id for instant slash-command registration while testing.
  guildId: process.env.DISCORD_GUILD_ID || null,
  maxChars: 1800,
};
