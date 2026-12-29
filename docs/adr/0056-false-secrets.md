# 0056. False secrets that nobody has a reason to open

- Status: Accepted
- Date: 2026-12-29

## Context

Tracewarden knows where browsers, wallets and tools keep what a thief wants ([ADR 0022](0022-who-reads-secrets.md), [ADR 0028](0028-tokens-of-developers.md), [ADR 0055](0055-what-thieves-take-today.md)). It is a list, so a thief that starts with something else goes unseen until it reaches the list.

Many start with something else: the files where people write their passwords themselves.

- [One that a handler of the SANS Institute looked at](https://isc.sans.edu/diary/30262) goes through the whole disk for text files with `pass`, `seed` or `wallet` in their name.
- [Unix Stealer](https://www.cynet.com/blog/unix-stealer-takes-aim-at-vpn-credentials-and-crypto-wallets/), in 2026, looks inside files for the words that come with a wallet.
- [The one hidden in Nx](https://socket.dev/blog/nx-packages-compromised), in 2025, asked the coding assistants of its victims to list all that looked like one.

We cannot watch every text file: anything may read those. We can add some that nothing has a reason to read.

## Decision

### Three files, that the owner asks for

`tracewarden decoys put` writes them, or a button of the application:

| File | Where | What it seems to be |
| --- | --- | --- |
| `passwords.txt`, `mots de passe.txt` in French | Documents | the passwords of someone who writes them down |
| `wallet private key.txt`, `wallet cle privee.txt` | Documents | the key of a wallet |
| `rootkey.csv` | Downloads | what Amazon gives to whoever makes a key for their whole account |

All of it is drawn at random on the machine, and opens nothing. **No name of an account is in there**: at random, it could be the one of somebody.

- **Never by itself.** A file named `passwords.txt` that one did not write is frightening. The owner puts them, and knows.
- **Never where a tool reads.** A false `~/.aws/credentials` would break the real tool on the day it is installed, and a false `~/.env` would be read by each Python project under the home that has none.
- **Never over something.** A file that is there is left alone, and the command says so.
- **As the owner, and not as root**: it is their home, and whoever writes there as root can be led elsewhere by a link.

### Known by what is in them, and not by a list

The last word of each file ends with 8 characters that are computed from the rest of it. `tw-sensor` looks at the few names above in the visible folders of each home, and reads those of 4 KB or less, once as long as they do not change. A file with the mark is a decoy; one without it is a file of
the owner, and is not watched.

- **Whoever wants to tell a decoy from a real file has to open it, and that is what we tell.** A list would have to be hidden from the programs of the owner, which are also what a thief runs as.
- Nothing to keep, nothing that needs an administrator, and nothing that gets lost when a file is moved to another folder. A decoy that a cloud copies to another PC works there too.
- It is one more thing that a privileged process reads. It takes the last word of a small file and compares it, and nothing else.

A program running as the owner can still ask `tracewarden decoys` where they are. It is made against us then, and the names are in our code anyway.

### Who may open one

**TW-DEC-002**, `high`: a program opened a decoy. Its list is short: what reads every file of a PC because it is its work. The search of the desktop, on Linux and Windows; antiviruses; what copies the documents to a cloud, such as OneDrive; and Tracewarden, which looks whether they are there.

**The rest is told, even the owner who opens it to see.** So it is how one tries it: open the file, and the alert comes. The words of the alert begin with that. A backup and a search in the whole home are told too, for each decoy and once in ten minutes at most. **It is normal** works for them, with a right of its own,
`decoys`: it opens nothing else. `[secrets] allow` has it as well.

**TW-NET-030**, `critical`: the program that opened a decoy then went to the Internet, as TW-NET-024 says for real passwords.

A decoy also counts as one more kind of secret for TW-FIL-019, three kinds within a minute.

### Nothing is stopped for a decoy alone

What pauses a thief ([ADR 0050](0050-stopping-a-thief-of-passwords.md)) keeps to TW-NET-024. A program that copies documents to a cloud reads a decoy and goes to the Internet: this is its work, and there are more of them than we know. Pausing one would leave its owner with documents that are not saved. It can be
looked at again, once we know how often TW-NET-030 is wrong.

### In `tw.event/4`

`target.secret` has one more value, `decoy`. Version 4 came with ADR 0055 and is open until 0.3.0, as is `tw.approvals/2` for the right.

## Consequences

- A thief that only takes what is on our lists is told as before: the decoys add nothing there. They are for those that search.
- **A search that begins with the real files is seen too late for these.** Nothing says in which order a program goes through a folder.
- A decoy that its owner writes in loses its mark, and is watched no more. `tracewarden decoys` then says that it is not there.
- A thief that only takes files of another kind (pictures, Word documents) opens no decoy.
- Someone else in the home may find `passwords.txt` and believe it. It opens nothing.

## Tried

With real programs, on Fedora 45, Windows 11 and Windows Server 2025.

- **None opens a decoy**: Files, Dolphin and the explorer of Windows showing the folder, VS Code opening it, `ls`, `find`, `stat` and `dir`, a scan by the antivirus of Windows.
- **Opens them, and is on the list**: the searches of GNOME, KDE and Windows, ClamAV, Syncthing. OneDrive and Nextcloud are there because of what they do: they were not tried with an account.
- **Told**: `cat`, `grep`, `rg`, `findstr`, `robocopy`, PowerShell, scripts of Python, a text editor, restic and Borg. Then a program of ours that reads the documents and opens a page: TW-NET-030 after 1.2 seconds on Linux, and 18 to 27 on Windows,
  where the firewall says late who goes out.
- `/usr/bin/borg` said to be normal is told no more, without letting any other script do the same.

## Alternatives considered

- **A false key of SSH, a false login of Chrome**: the real ones are watched already, and a false one among them confuses the program that they belong to.
- **Passwords that call home when they are used** (canary tokens): they need a server of ours, and Tracewarden sends nothing.
- **Hidden folders**: thieves look there too, but so do tools, and an owner forgets what they do not see.
- **The mark in the name, or in an attribute of the file**: seen without opening it.
- **Decoys made for each machine by a language model**, with the names of its owner: more like the real thing for a person, and no different for a program that looks for `pass`.
