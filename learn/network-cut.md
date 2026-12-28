# The network is cut

For the alert TW-RSP-008, and for `tracewarden internet`.

## What happened

Someone cut the network of this machine with Tracewarden: with the button of the application, or with `tracewarden internet off`. Nothing leaves this machine and nothing comes in: neither the Internet, nor the local network, printer
included. Its programs go on running, and say that there is no connection.

**To give it back**, once you know what happened: the button of the application, or

```sh
sudo tracewarden internet on
```

On Windows, `tracewarden internet on` in a terminal of an administrator. **No password at hand? Restart the machine**: the network is back.

You did not cut it? Ask whoever uses this machine. If nobody did, a program did it, and gained nothing by it: look at the alerts that came before.

**While it is cut, take your time.** What was on its way out is stopped, and nobody can give orders to a program here any more:

1. Read the alerts: which program, since when, and what it read.
2. End the program: `tracewarden pauses` shows the ones that were stopped. Then look for what brings it back: `sudo tracewarden hunt`.
3. **From another device**, such as your phone on its own connection: sign out everywhere from your mail, then change the passwords that were read. What left before the cut is gone.
4. Copy what matters to a disk that you unplug.
5. Give the network back once the program is gone. If you are not sure that it is, install the machine again: it is the only certain way.

## How the attack works

Nearly everything that an intruder does goes through the network:

- [T1041](https://attack.mitre.org/techniques/T1041/): what was stolen leaves by it.
- [T1071](https://attack.mitre.org/techniques/T1071/): the program asks what to do next, over connections that look like those of a site.
- [T1219](https://attack.mitre.org/techniques/T1219/): someone moves your mouse, with an ordinary tool for remote help.
- [T1105](https://attack.mitre.org/techniques/T1105/): it fetches the rest of itself.

**In real life:** the first program is often only there to fetch another one. Emotet brought TrickBot, which brought Ryuk, a ransomware, days or months later. In between, there was time to cut the network.

**What it does not stop:** a program that already has all it needs. A ransomware goes on encrypting without a network: there, pausing it, or turning the machine off, comes first.

## How to defend

- **Cut first, think after.** A minute without a network costs nothing. The button asks for no password, for this reason.
- Someone on the phone wants you to give the network back, or not to cut it? That person is the attack.
- A cable that is pulled out does the same. Turning the Wi-Fi off does less: a program can turn it on again.

**What Tracewarden does:** on Linux, it adds one table to `nftables`, beside those of your firewall, which are not touched. On Windows, two rules of the firewall, which win over the others. What was open is closed, so that nothing waits to leave
once the network is back. It takes the password of an administrator to undo it, so a program that runs as you cannot. Tracewarden never cuts the network by itself.

**What it does not cut:** a virtual machine that has the network card for itself, or is plugged into it by a bridge. On Windows, it needs the firewall of Windows: if another antivirus took its place, the button says that it cannot.

Over SSH or a remote desktop, `tracewarden internet off` refuses, as it would cut you off too: only someone at the machine could give it back.

## Try it in a lab

It is safe, on any machine that you sit at. Save what you are doing on a site first.

1. `tracewarden internet off`
2. Open a page: nothing. `tracewarden internet` says why.
3. `sudo tracewarden internet on`, and the page is there.

To see what was added, on Linux, before the third step:

```sh
sudo nft list table inet tracewarden_cut
```

## Go further

- [What to do when a computer is infected, by the French agency that helps victims](https://www.cybermalveillance.gouv.fr/tous-nos-contenus/fiches-reflexes/virus-informatiques)
- [MITRE ATT&CK, how programs are given orders](https://attack.mitre.org/tactics/TA0011/)
- `tracewarden learn secrets-that-leave`: passwords that were read, and what to change
- `docs/adr/0051-cutting-the-network.md`: how it is cut, and why it is given back this way
