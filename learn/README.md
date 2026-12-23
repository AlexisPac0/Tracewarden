# Learning sheets

Every detection ships with a sheet that `tracewarden learn <topic>` opens and that each alert
links to. One Markdown file per topic, `learn/<topic>.md`, licensed CC BY 4.0. A rule names its
sheet by topic (`learn = "ssh-bruteforce"`), and several rules for one attack share a sheet.

Every sheet has these five sections, each a level-2 heading written exactly as below;
`cargo xtask test-rules` checks them:

```markdown
## What happened
What the alert means on this machine.

## How the attack works
The technique, its MITRE ATT&CK ID, a real-world example.

## How to defend
Configuration, hardening, what Tracewarden does automatically.

## Try it in a lab
How to reproduce it safely against a lab target.

## Go further
Links.
```

**In French.** Each sheet has its French version, `learn/fr/<topic>.md`, with these headings: `Ce qui s'est passé`, `Comment marche l'attaque`,
`Comment se défendre`, `Essayer chez soi`, `Pour aller plus loin`. English comes first. A test checks that both have the same blocks,
the same commands and the same links, so a change to one is a change to both; only the comments inside the commands are translated.

`tracewarden learn` takes the language of the session, or the one asked: `tracewarden learn --lang en ssh-keys`.

**In the program.** The sheets are part of the program: a new one is added to `SHEETS` in
`crates/tw-cli/src/learn.rs`, which a test checks. `tracewarden learn` alone lists them, and an
alert's ID works as a topic: `tracewarden learn TW-IDN-002`.
