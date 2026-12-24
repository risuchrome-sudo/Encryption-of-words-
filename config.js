function Token(value) {
  return value;
}

export const config = {
  // Replace "Token" with your Discord bot token from
  // https://discord.com/developers/applications -> Bot -> Reset Token.
  token: Token("Token"),
  // Optional: a server id for instant slash-command registration while testing.
  guildId: process.env.DISCORD_GUILD_ID || null,
  maxChars: 1800,
};
