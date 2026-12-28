# Someone else uses your PC

For the alerts TW-NET-026, TW-NET-027 and TW-RSP-009.

## What happened

A program runs that lets someone elsewhere see your screen, and use your mouse and keyboard: AnyDesk, TeamViewer, RustDesk, Quick Assist and their like. The alert gives its name.

**Is someone on the phone, or a message on the screen, asking you for this? It is a scam.** Neither Microsoft, nor your bank, nor the police works this way.

1. **Hang up.** Do not explain, do not wait for them to finish.
2. Cut the network of this machine, with the button of the application or `tracewarden internet off`. Whoever is in is out.
3. Call your bank, with the number on your card, if you opened its site or gave a code while they were there.
4. Remove the tool, and change your passwords from another device: mail first, then the bank.
5. `sudo tracewarden hunt` looks for what they left. See also `tracewarden learn already-inside`.
6. Report it. In France, [17Cyber](https://17cyber.gouv.fr) says what to do, and how to file a complaint.

**Is it you?** You help someone, or someone that you called yourself helps you. Then click on **Allow** in the application, or:

```sh
sudo tracewarden approve --tool AnyDesk      # it may, from now on, wherever it is
tracewarden approve                          # what may, and the ID to take it back
```

Take it back when they are done. On Windows, do it in a terminal of an administrator, without `sudo`.

| Alert | What it says |
| --- | --- |
| TW-NET-026 | The tool started, and was not on this machine before Tracewarden |
| TW-NET-027 | It was there before. It is told once, and never stopped. If you do not use it, remove it: someone may have left it |
| TW-RSP-009 | It was stopped, and waits for your answer |

## How the attack works

A window says that the PC is infected, with a number to call. Or the phone rings: it is "Microsoft", or "the fraud service" of your bank. A kind voice has you install a tool, and read out the code that it shows. From then on, they are sitting at your PC. They show you ordinary lines of a log as if these were viruses, open the site of your bank "to check", and hide the screen while they send themselves money. In 2025, such false supports cost their victims [2.1 billion dollars](https://cyberscoop.com/fbi-internet-crime-complaint-center-annual-cybercrime-report/) in what the FBI was told of alone.

The tool is an honest one, signed by its maker, so no antivirus stops it. [T1219](https://attack.mitre.org/techniques/T1219/) is its number in MITRE ATT&CK.

Companies are attacked in the same way, without a call: a mail has an "invoice" or an "invitation", which is ScreenConnect or another of these under a false name. It installs itself, and waits.

## How to defend

- **Nobody who calls you needs to see your PC.** Hang up, then call back with a number that you find yourself.
- Never read out a code that a program or a message shows you.
- Tell it to those around you who are less at ease with computers. These people look for them first.
- To help someone from afar, call them yourself, and have them take the approval back once it is over.

**What Tracewarden does.** It knows more than fifty of these tools, by the name of their file and, on Windows, by what their maker wrote in it: another name does not hide them. One that was not there before is stopped as soon as it starts, from the first day and without a simulation, until you say that it is yours. **Saying so takes the password of an administrator**, and a question that reminds you of all this.

On Linux, it is paused and its connections are closed. On Windows, it is closed and kept out of the network, which also holds for one that is a service and starts with the PC.

To be only told, in `/etc/tracewarden/config.toml`, then `sudo systemctl restart tw-core`:

```toml
[control]
mode = "simulate"                            # or "off"
allow = ["RustDesk"]                         # those that may, without a question
```

**What it does not see:**

- **A tool that is not in its list**, or that was changed so as not to be known. TW-PHY-016 tells of a program that records the screen, whatever its name.
- One that you already use: whoever has you read out its code comes in through it.
- What happens in the browser: a site can share your screen, not use your mouse.
- On Windows, the first second or two: the tool can show its window before it is closed.
- Remote Desktop and SSH, which are parts of the system: `tracewarden audit` says whether they are on.

## Try it in a lab

On a virtual machine, with the real tool:

1. `tracewarden watch` in one terminal.
2. Fetch [RustDesk](https://rustdesk.com), and start it. TW-NET-026 comes at once, then TW-RSP-009. On Linux, its window does not answer any more; on Windows, it is gone.
3. `tracewarden pauses` says what was done.
4. `sudo tracewarden approve --tool RustDesk`, then start it again: it works, and nothing is told.
5. `tracewarden approve` gives its ID, and `sudo tracewarden approve --remove ID` takes it back.

## Go further

- [LOLRMM](https://lolrmm.io), the public list of these tools and of what they leave
- [How these scams go](https://rustdesk.com/blog/avoid-remote-desktop-scams), told by the makers of one of these tools
- [MITRE ATT&CK T1219](https://attack.mitre.org/techniques/T1219/)
- `docs/adr/0052-who-controls-this-machine.md`: how it is known, and why it is stopped from the first day
