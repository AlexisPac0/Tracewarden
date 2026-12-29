# Decoys

For the alerts TW-DEC-002 and TW-NET-030.

## What happened

A program opened a false secret, that Tracewarden put in your home when you asked for it. The file opens nothing, and nothing has a reason to read it: whoever does is going through your files.

| Alert | What happened | What to think |
| --- | --- | --- |
| TW-DEC-002 | A program opened a decoy | High: did you do it? If not, something is looking for your passwords |
| TW-NET-030 | The same program also went to the Internet | Critical: act first, and look for the reason after |

Do you know why? Honest reasons:

- you opened the file yourself, to see;
- you searched for a word in all your documents, with `grep` or an editor, or you asked a coding assistant to;
- a backup, an antivirus or a tool that copies your documents to a cloud, that Tracewarden does not know.

For the last ones, click on **It is normal** under the alert, in the application, or run `sudo tracewarden approve 1234`, with its number. This program may then open decoys, and nothing else that matters. What is allowed in `[secrets] allow`, in the configuration, may open them too.

**If you do not know, act now, from another device:**

1. Cut the network of this machine, with the button of the application or with `tracewarden internet off`: `tracewarden learn network-cut`.
2. Look at the alerts just before and after: what goes through your files often reads the browser too. `tracewarden learn stolen-secrets` says what to do then.
3. **Do you keep real passwords in a file?** They are read as well: change them, the ones of your mail and of your bank first.
4. What did you install last? A cracked game, a package, an extension of your editor, a command copied from a page.

## How the attack works

A thief of passwords knows where browsers and wallets keep theirs. For the rest, it searches: many people write their passwords in a file, and give it a name that says so.

- [T1083](https://attack.mitre.org/techniques/T1083/): it lists the files of the home, and keeps those whose name has `pass`, `seed`, `wallet` or `key` in it.
- [T1552.001](https://attack.mitre.org/techniques/T1552/001/): it opens them, or looks in every small file for what has the shape of a key.
- [T1041](https://attack.mitre.org/techniques/T1041/): it sends them all, without looking. Someone sorts them later.

**In real life:** in 2025, a stolen version of Nx, a tool for developers, asked the coding assistants of its victims to find such files for it.

A decoy turns this around. The program cannot know which file is false before it opens it, and it is seen when it does.

## How to defend

- **Put the decoys**, in your own session and without `sudo`:

  ```sh
  tracewarden decoys put
  ```

  It writes three files: false passwords and a false key of a wallet in your documents, and the false keys of an Amazon account in your downloads. It never writes over a file of yours. `tracewarden decoys` lists them, and `tracewarden decoys remove` takes them away.
- **Never write in them.** What you write in one makes it a file of yours, and nobody watches it any more.
- **Keep your real passwords in a manager**, never in a file: Bitwarden, KeePassXC, or the one of your browser with a main password.
- Tell whoever shares this account that these files are false.

**What Tracewarden does:** each decoy ends with a word that has a mark, computed from the rest of the word. It is how it tells a decoy from a file of yours with the same name, which it does not watch. The search of your desktop, OneDrive and the antivirus of Windows are left out, as they read every file. Nothing is stopped for a decoy
alone.

**What it does not see:** a program that takes only what it knows, and never searches; those are told by the other alerts. One that searches for something else, pictures or Word documents. And one made against Tracewarden, that can ask it where the decoys are, as you do.

## Try it in a lab

On your own machine. Nothing here is a secret:

1. `tracewarden decoys put`, and wait 30 seconds, the time for them to be found.
2. `cat ~/Documents/passwords.txt > /dev/null`: TW-DEC-002 at once in `tracewarden watch`, with `/usr/bin/cat`. The name of the file is in the language of your session, and `tracewarden decoys` gives it.
3. The same program is told once in ten minutes for each file: use another one to be told again at once.

## Go further

- [A thief that goes through the whole disk for such files](https://isc.sans.edu/diary/30262), by a handler of the SANS Institute
- [The theft by Nx, by Socket](https://socket.dev/blog/nx-packages-compromised)
- `docs/adr/0056-false-secrets.md`: where the decoys are, how they are known, and why none stops a program
