# The web, diverted

For the alerts TW-NET-032, TW-NET-033, TW-NET-034 and TW-NET-035.

## What happened

Something new stands between this machine and the sites that you visit. The address in your browser is still the right one, and so is the lock.

| Alert | What changed | What it allows |
| --- | --- | --- |
| TW-NET-032 | A certificate that can vouch for any site | To pass for your bank, with the lock, and to read what goes to it. High |
| TW-NET-033 | A proxy on the Internet, or a file that says which one | To see where you go, and all the rest with the certificate above. High |
| TW-NET-034 | The server that says where sites are (DNS) | To lead you to a false site. Medium |
| TW-NET-035 | A line in the file `hosts` | The same for one site, or to keep an antivirus from its updates. Medium |

Do you know why? Honest reasons:

- you just installed an antivirus, AdGuard, or a tool for developers such as mkcert, Fiddler or mitmproxy: they add a certificate, which often has their name;
- this machine belongs to a company or a school;
- you chose a DNS or a proxy yourself, or you make a site and wrote its address in `hosts`.

**If you do not know why, log in nowhere until it is gone:**

1. **Remove it.**
   - *A certificate*: on Windows, `certlm.msc`, or `certmgr.msc` if the alert names someone, then *Trusted Root Certification Authorities*. On Fedora, delete the file of the alert in `/etc/pki/ca-trust/source/anchors`, then `sudo update-ca-trust`. On Debian and Ubuntu, in `/usr/local/share/ca-certificates`, then `sudo update-ca-certificates --fresh`.
   - *A proxy or a DNS*: in the network settings of the system, back to automatic.
   - *A line of `hosts`*: open the file as an administrator, in `/etc` or in `C:\Windows\System32\drivers\etc`, and delete the line.
2. **Find what put it there.** The alert shows the command when it was seen. `sudo tracewarden hunt` shows what starts by itself, and what else stands before the web.
3. **Change the passwords** typed since then, from another device, the one of your bank first.

## How the attack works

- [T1553.004](https://attack.mitre.org/techniques/T1553/004/): your browser believes a site when someone that it trusts vouches for it. A few dozen organisations in the world can. A program with the rights of an administrator can add one more.
- [T1557](https://attack.mitre.org/techniques/T1557/): with a proxy as well, all that you do goes through the machine of the thief. It opens each message, reads it, closes it again with its own certificate, and sends it on.
- [T1565.001](https://attack.mitre.org/techniques/T1565/001/): a DNS or a line of `hosts` sends you to a copy of the site. Without the certificate the browser warns. Many people click anyway.

**In real life:** in 2015, new laptops of Lenovo came with Superfish, a program that put advertising in pages. It added its certificate to each PC, with the same key everywhere: anyone who had it could pass for any bank. Before that, DNSChanger had changed the DNS of about four million machines.

## How to defend

- **Install nothing that asks for the rights of an administrator** without a reason that you understand: all of this takes them, or nearly.
- **An antivirus that looks inside the web** adds its certificate. This option can be turned off in most of them: the browser already checks sites.
- **Never go on when the browser warns** about a certificate, on the site of a bank or of your mail.
- Use a password manager or a passkey: neither gives a password to a false site.

**What Tracewarden does:** every ten seconds, it compares these settings with what they were, whoever changes them and however. It then looks for the command that did it. What is on this machine or in your house, such as the proxy of an antivirus, is only in the journal. About fifty well-known DNS raise no alert, and neither do the thousands of lines of a
blocker of advertising.

**What it does not see:** a proxy that a browser sets for itself, a certificate written straight in the files of Firefox, and the DNS that your box was told to give. It only tells: removing the wrong one would cut a company from its own network.

## Try it in a lab

On your own machine. The address `203.0.113.7` belongs to nobody, and each change is undone by the next command:

1. On Linux, a site in `hosts`. TW-NET-035 comes within ten seconds:

   ```sh
   echo "203.0.113.7 bank.example.org" | sudo tee -a /etc/hosts
   sudo sed -i "/bank.example.org/d" /etc/hosts
   ```

2. With GNOME, a proxy that is not used as long as its mode is off. TW-NET-033 comes at once:

   ```sh
   gsettings set org.gnome.system.proxy autoconfig-url http://203.0.113.7/a.pac
   gsettings reset org.gnome.system.proxy autoconfig-url
   ```

3. On Windows, in PowerShell as an administrator, the same as the first. Then open the file and delete the line:

   ```powershell
   Add-Content C:\Windows\System32\drivers\etc\hosts "203.0.113.7 bank.example.org"
   ```

## Go further

- [Superfish](https://en.wikipedia.org/wiki/Superfish), and [DNSChanger](https://en.wikipedia.org/wiki/DNSChanger), on Wikipedia
- [Install a root certificate](https://attack.mitre.org/techniques/T1553/004/), in the list of MITRE, with those who do it
- `docs/adr/0060-the-web-diverted.md`: how each is seen, and why a certificate is read without any right
