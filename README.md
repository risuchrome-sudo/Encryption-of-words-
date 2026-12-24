# encword

A compact, tamper-evident "encrypted word" format and a Discord bot that uses it.

Each word:

- is encrypted with **two independent layers**: ChaCha20-Poly1305 inside AES-256-GCM,
  with separate keys derived from the 32-byte master key using HKDF-SHA256;
- is written with its **own custom 64-symbol byte alphabet** (shuffled letters, digits, `$` and `-`), not standard base64;
- always ends with the literal terminator `???`;
- carries a 16-byte **keyed signature** in the 22 symbols just before `???`.

Delete, swap, retype or reorder any character and decryption fails: the signature,
the AES-GCM tag and the Poly1305 tag are all checked before any plaintext is
returned. Removing a character and adding a similar one back does not work, because
the signature that travels inside the word no longer matches. Copying the whole
word as-is to another server or chat still decrypts there, as long as that server
has the same key.

## Word layout

```
body(version=2 | keyId | nonce(12) | aes-256-gcm( chacha20-poly1305 ciphertext | inner tag(16) ) | outer tag(16))   signature(16 bytes)   ???
└────────────────────────────── custom-alphabet text ───────────────────────────────────────────────────────────┘   └── 22 symbols ──┘   └ 3 ┘
```

- `version` = 2, `keyId` = 1..255 (lets the bot hold several keys for rotation).
- `nonce` is 12 fresh random bytes per encryption, so the same text encrypts differently every time.
- The plaintext is first encrypted with ChaCha20-Poly1305, then that result is encrypted again with AES-256-GCM. Both layers authenticate the header, keyId and nonce as AAD.
- `signature` is the first 16 bytes of `HMAC-SHA256(macKey, body)`, written as 22 symbols. It covers the whole body and is checked first.
- Words made by the older version 1 format (single ChaCha20-Poly1305 layer plus a 2-byte seal) still decrypt.

Overhead is 46 bytes plus the 16-byte signature, which makes a word about 1.33× the
text length plus 87 characters. For example, `hello from the cli` (18 bytes) becomes
a 111-character word.

## Setup

```bash
npm install
npm run keygen          # prints ENCWORD_KEY=<64 hex chars>
```

Copy the printed line into `.env` (see `.env.example`). Then open `config.js` and
replace the placeholder token:

```js
token: Token("Token"),   // -> Token("your real bot token")
```

The token comes from https://discord.com/developers/applications → your app → Bot.
Enable the **Message Content** intent only if you later add prefix commands; the
slash commands here need none. Invite the bot with the `applications.commands` scope.

```bash
npm start
```

Optional: set `DISCORD_GUILD_ID` in `.env` to register commands in one server
instantly; otherwise global registration can take up to an hour.

## Discord commands

Both commands reply **ephemerally**: only the person who ran the command sees the
encrypted word or the decrypted text. Slash-command input is not posted in the
channel, so nothing is left behind.

- `/encrypt text:<your text> [limit:<max word length>]` — returns the encrypted word.
  If the word would exceed `limit` (default 1800, max 1800), the reply tells you
  exactly how many characters to remove.
- `/decrypt word:<encrypted word>` — returns the original text, or says the word was
  tampered with.

## CLI

```bash
export ENCWORD_KEY=<your hex key>
node src/cli.js encrypt "hello"            # -> 7ZGh...???
node src/cli.js decrypt '7ZGh...???'       # -> hello
node src/cli.js demo                       # roundtrip with a throwaway key
node src/cli.js keygen
```

`decrypt` exits 1 and prints `Tampered or invalid word (...)` when the word is changed.

## Length limit

Tokens are compact so they fit Discord (and other apps) without hitting message
limits. `maxPlaintextBytes(maxChars)` gives the exact text budget: 1800 characters
of word fits 1285 bytes of UTF-8 text. Anything bigger is refused with the number of
characters to remove, rather than silently truncating and losing the message.

## Keys and rotation

- `ENCWORD_TOKEN` — Discord bot token. Alternatively edit `Token("Token")` in `config.js`.
- `ENCWORD_KEY` — key id 1 (default). `ENCWORD_KEY_ID` overrides its id.
- `ENCWORD_KEY_2` — optional second key, id 2, so old and new words can both decrypt.
- `ENCWORD_ACTIVE_KEY_ID` — which key id `/encrypt` uses (default 1).

Keep the key out of git (`.env` is ignored). A word can only be decrypted with the
key that made it.

## Honest security notes

- This is real encryption: without the key, the ciphertext cannot be read and any
  change is detected. It is not "unbreakable by any encryption" — anyone who has the
  key (the bot) can decrypt, as with every encrypted-message system.
- Discord is not end-to-end encrypted: the bot process holds the key and sees the
  plaintext in memory. Ephemeral replies hide the output from other users in the
  channel and nothing is logged by the bot, but Discord's servers still carry the
  message. If the bot operator should not be able to read messages either, that needs
  client-side keys instead of a server-side bot.
- The key is never sent to Discord and never printed by the bot.

## Diagnostics

While the bot runs, its terminal shows timestamped lines prefixed with
`[diag <ISO time> up=<process uptime> pid=<process id>]`. These are written to
the terminal only, not to a log file.

- `heartbeat` lines record each gateway heartbeat acknowledgement latency;
  slow acknowledgements log `heartbeat event=slow-ack`, and a missing
  acknowledgement logs `gateway event=heartbeat-missed sinceMs=...`.
- `gateway` lines record disconnects, reconnect attempts, resumes and replayed
  event counts, with close codes.
- `interaction` lines record arrival age and acknowledgement latency. Command
  content, options, users and interaction IDs are not logged.
- `event-loop` lines appear only when a timer runs late, with the gap and the
  process CPU time used during it.
- `duplicates` lines use a per-token local instance lock plus a `/proc` scan
  (startup and every 60 seconds). The lock stores only a PID and process start
  time; the token itself is never written.
- `status` summarises uptime, duplicates, loop lag, gateway counters, heartbeat
  latency and interaction counts every 5 minutes.
- `diagnosis` lines name the most likely cause from the last 60 seconds of
  evidence, followed by `evidence detail=...` and `note detail=...` lines.

The diagnosis labels are evidence-based, not guesses:

- `process-suspension`: a timer was late while almost no process CPU was used
  (for example an Android/Termux freeze or OS scheduling pause), or the wall
  clock jumped ahead of the monotonic clock.
- `event-loop-blocked`: a timer was late and process CPU use roughly matched
  the gap, indicating synchronous work, GC or CPU contention.
- `network-instability`: gateway close/reconnect/resume, a missed heartbeat
  acknowledgement, or a slow heartbeat acknowledgement, while the local event
  loop stayed healthy.
- `possible-duplicate-instance`: the local lock or `/proc` scan found another
  bot process. If a fresh interaction gets `10062` while local evidence is
  clean, it reports a possible duplicate on another device or an invalidated
  token, because that cannot be proven locally.
- `unclassified`: no local stall, gateway fault or duplicate evidence was
  recorded in the window; keep the surrounding lines as the evidence.

Diagnostics use one unref'd 1-second timer, keep bounded in-memory history, and
swallow their own failures so logging cannot stop the bot.

## Troubleshooting

`could not acknowledge /encrypt ... 10062 Unknown interaction` means Discord
rejected the initial acknowledgement because it arrived more than 3 seconds after the
command was created, or because the interaction token was already consumed or
invalidated. The bot logs the interaction's age and the likely cause:

- **Only one copy of the bot can run per token.** Discord delivers each interaction to
  every connected session with the same token, so if an older copy is still running
  (another Termux session, a background process, or another machine), one copy
  answers and the others get `10062`. Stop every other copy, then run the command
  again. Old copies started before this check existed have to be stopped by hand.
- **On Termux**, Android can freeze background processes, so the interaction event is
  read too late. Run `termux-wake-lock` before `npm start` to keep the process awake.
- If a copy cannot be stopped, reset the bot token in the Discord Developer Portal
  and put the new token in `ENCWORD_TOKEN`.

## Tests

```bash
npm test
```

Covers round trips (empty, unicode, long), custom alphabet, single-character
deletion/insertion/block removal across many words, swap/retype attacks, embedded
signature edits, missing `???`, wrong key, unknown key id, legacy v1 words, and the
exact length boundary.
