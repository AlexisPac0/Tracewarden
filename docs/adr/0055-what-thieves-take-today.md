# 0055. What thieves take today

- Status: Accepted
- Date: 2026-12-29

## Context

[ADR 0022](0022-who-reads-secrets.md) and [ADR 0028](0028-tokens-of-developers.md) tell who opens the passwords of a browser, private keys, and the tokens of a developer. The thieves of this autumn take more. The one that
[Symantec](https://www.security.com/threat-intelligence/aoki-infostealer-ai-targeting) and [Check Point](https://research.checkpoint.com/2026/infostealer-riding-the-ai-train/) looked at in October 2026 has a routine for each of these:

- the coding assistants: Claude, Codex, Cursor, Windsurf, Copilot;
- wallets of cryptocurrency, as programs and as extensions of the browser;
- Discord, Telegram and Steam, which stay logged in thanks to a file.

Tracewarden saw the first thing that such a thief reads, the browser. One that starts with a wallet, or that only wants the assistants, went unseen.

## Decision

### Three more kinds of secrets, in `tw.event/4`

| `target.secret` | Files, in each home |
| --- | --- |
| `ai_token` | the login of Claude Code, Codex, Gemini, Copilot, opencode, Qwen, Goose, Cursor and Windsurf |
| `wallet` | Bitcoin Core and its family, Electrum, Exodus, Atomic, Guarda, Sparrow, Wasabi, Monero, Ethereum, Solana, Coinomi; and the files of 15 extensions, MetaMask and Phantom among them, in each browser made from Chrome |
| `session` | Discord, Telegram, Steam, Signal, Slack |

`tw.event/3` is the one of 0.2.0 and does not change: version 4 is the same with these three.

The files of extensions that keep passwords, such as Bitwarden, are of the kind `browser`: they are passwords in a browser. An extension is known by its number in the store, that Chrome gives to the folder where it writes. Each number in the list was looked up in the store.

**Only what opens something is watched**, not all that a thief copies. Steam keeps the names of its accounts in `loginusers.vdf`, that other launchers read every day, and its session in `local.vdf`, that nobody else does. Ledger Live has no key, only what one owns.

### Whose reading is honest

Each kind has its rule, TW-FIL-020, 021 and 022, with a list of programs, as before. Real programs were installed to write these lists, on Fedora and Windows, and most of them do not live where a program should:

- **the assistants install themselves in the home**, in a folder for each version;
- **the Discord of the packages** only fetches the real one, which it puts in `~/.config`, and Steam does the same.

Anyone who can write in a home can put a program there, and pass for them. ADR 0022 trusts nothing in a home, and would tell its owner at each update, several times a week: one learns to click without reading. So the lists have these folders, and only these. A thief made against
Tracewarden can hide there; those that exist read from a folder of their own, from `python` or from `node`.

`node` is not in the list of assistants: Gemini is written in it, and is known by its script, `target.script`, where npm puts it. Installed elsewhere in a home of Linux, it is told once, and its owner says that it is normal: that counts for this script and no other
([ADR 0049](0049-saying-that-something-is-normal.md)).

### How serious, and what follows

| | Alone | Then goes to the Internet | Three kinds in a minute |
| --- | --- | --- | --- |
| `ai_token` | medium, as the tokens | TW-NET-025, high | TW-FIL-019 |
| `wallet`, `session` | high, as the browser | TW-NET-024, critical | TW-FIL-019 |

In the configuration, an assistant belongs to `[tokens] allow`, a wallet and a session to `[secrets] allow`. **One click gives less**: whoever says that a portable Telegram is normal does not let it read the passwords of the browser. So `wallets` and `sessions` are two rights of their own
for **It is normal**, in `tw.approvals/2`. Version 1 is read. What was approved for `secrets` covers them, as it covers the tokens.

TW-NET-024 is also what stops a thief ([ADR 0050](0050-stopping-a-thief-of-passwords.md)), once its owner has asked for it. On Windows, a program is ended as soon as it reads the passwords of a browser. **It is not for a wallet or a session**: portable versions of
these programs are common there, and ending one while it writes its wallet would do the harm that we want to prevent.

## Consequences

- A wallet, a chat or an assistant that Tracewarden does not know raises an alert each time its file changes, until its owner says that it is normal.
- **The extensions of Firefox are not seen**: the name of their folder is drawn at random on each machine, and what says which is which is in a file of settings that we do not read.
- Looking for all this takes 2.7 ms every 30 seconds instead of 1.6, with three browsers and thirty Flatpaks.
- Files moved elsewhere are not known: `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, a wallet in a folder that one chose. Neither are the keys in the variables of the environment.
- The list grows old. Each new thief that is described in public is a reason to look at it again.

## Alternatives considered

- **Every file that an extension writes**, without a list: an alert about an extension that keeps a list of recipes, with the same words as for a wallet.
- **Telling Discord, Telegram and the others apart**, so that each may read its own file only. It takes five rules in the place of one, to see Telegram read what Discord keeps, which no thief does.
- **Reading what `node` runs from its arguments**: they are what the process says. The kernel says it when the program starts, and it is what is used.
