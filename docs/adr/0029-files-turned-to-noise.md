# 0029. Seeing files turned to noise

- Status: Accepted
- Date: 2026-12-23

## Context

Ransomware encrypts the photos and the documents of its victim, and sells the key. On a personal computer it needs no right: files are
their owner's to write, and it runs as their owner. It takes minutes, so an alert within the first seconds saves most of the files.

Counting writes does not find it. `git checkout`, `npm install`, a build or an import of photos write thousands of files a minute, and
an alert at each of them would soon be ignored.

What no honest program does is to **leave a file named `photo.jpg` that is not a picture any more, but noise**.

It lands in steps: the event, the source in `tw-sensor`, then the rule.

## Decision

### Told after each file that was written

`fanotify` tells `tw-sensor` when a file that was open for writing is closed, on the file systems that hold the homes. Nobody waits:
it is told after. It costs 6 microseconds for each file (measured, 50 000 files), a tenth of a second for a build that writes 15 000.

Only names that promise something are looked at: pictures, videos, music, documents, archives, and text such as source code. The
promise can be anywhere in the name, as ransomware adds to it: `photo.jpg`, `photo.jpg.locked`, `photo.jpg.id-12.mail`.

### Noise is measured on the first 4096 bytes

A file is `scrambled` when both hold:

- it does not start as a known format does (JPEG, PNG, ZIP, PDF, MP4 and so on);
- its bytes cannot be told from chance. The test is chi-squared: in noise, the 256 values come about as often as each other, and
  the figure is 255 with little around it (350 at most in 20 000 tries). We take less than 400. Text gives 50 000 or more.

Compressed data passes the second test: the middle of a ZIP is as even as noise. This is why the first one is needed, and why a file of a
known format is left alone. The start of a file is where a format says its name, and what encryption destroys first.

Good encryption cannot fail this test: if it did, it would be weak.

### Its content is read by a privileged process

Our rule is that nothing is analysed with privileges. This is an exception, and a small one: `tw-sensor` counts how many times each byte comes,
and compares the start with a list. No length, no offset and no structure is taken from the file. The other way, sending
the content of private files to `tw-core`, would write them in the journal.

### Who did it

The process is asked in `/proc`, as in [ADR 0022](0022-who-reads-secrets.md). A script that calls `openssl` for each file starts a process that
is gone before we ask. The programs source ([ADR 0027](0027-which-programs-start.md)) saw it start, so it is asked next. If it does not know, `actor.exe` is
`unknown` and `actor.uid` the owner of the file. The rule counts by user and not by program, for that same script.

### A user is told 256 files at once, then 4 a second

The rule needs 5, and the rest would only fill the journal. A limit for each minute, the first idea, left the rest of the minute blind: a
second program encrypted unseen, as a try in a virtual machine showed.

## Consequences

- **One more use of `CAP_SYS_ADMIN` at the start**, given up with the others: marking a whole file system takes it. A home that is
  mounted later, such as an encrypted one that opens at login, is not watched, and neither is a USB disk.
- **It can be avoided by who knows it**: by leaving the first 4 KiB of each file as they are, by writing the start of a JPEG first, by
  writing the noise as text, by using `7z` with a password, or by giving files names that promise nothing and removing the others. It finds the
  ransomware that exists, not the one written against it. False files to open (TW-FIL-005) and copies that cannot be erased
  (TW-FIL-013) will add to it.
- **Encrypting on purpose looks the same**: `gpg` on a folder raises an alert. `[encryption] allow` is for backups that do it every night.
- Nothing is stopped here: [ADR 0030](0030-pausing-ransomware.md) does it.
- Files under 256 bytes are not looked at: there is too little to tell.
- **The folder of Steam does not count** (since 0.2.1): Steam downloads itself in a compression of its own, `.zip.vz`, that no list of formats has, and games hide what they hold. Installing it raised a critical alert. What encrypts
  files also encrypts those beside.

## Alternatives considered

- **eBPF**, to choose the files in the kernel: less work for each file, but it does not say what is in them, and it depends on functions of the kernel that
  change. The cost measured does not ask for it.
- **Counting renames and removals**: they are honest most of the time.
- **Shannon entropy**, the usual measure: it says the same with logarithms, and its threshold depends on how much is read.
- **False files in the folders of the user** first: they work, but they are in the way, and need someone to put them there. They come later.
