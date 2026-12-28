# Le pare-feu

Pour les alertes TW-NET-028 et TW-NET-029.

## Ce qui s'est passé

- **TW-NET-028, le pare-feu a été éteint.** N'importe qui sur le même réseau peut maintenant essayer d'atteindre ce qui attend sur cette machine : des dossiers partagés, une imprimante, un jeu, un serveur que tu testes.
- **TW-NET-029, on lui a dit de laisser entrer n'importe qui.** Il est toujours allumé, mais ce dont aucune règle ne parle peut entrer, ou une nouvelle règle laisse n'importe qui atteindre tous les programmes, ou le bureau à distance.

L'alerte montre la commande s'il y en a eu une, ou le programme qui l'a fait. Sous Windows, `WmiPrvSE.exe` veut dire PowerShell.

**C'était toi ?** Tu l'as peut-être éteint pour faire marcher un jeu, une imprimante ou une machine virtuelle, ou remplacé par un autre pare-feu. Rallume-le une fois que ça marche, et n'autorise que ce programme.

**Si ce n'était pas toi**, celui qui l'a fait avait déjà les droits d'administrateur. Rallume-le :

```sh
sudo systemctl enable --now firewalld     # Fedora
sudo ufw enable                           # Ubuntu, Debian
sudo firewall-cmd --get-default-zone      # must not say "trusted"
```

Sous Windows, en administrateur :

```powershell
Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block
Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | Sort-Object DisplayName | Format-Table DisplayName, Profile
```

Regarde ensuite ce qui est arrivé juste avant dans Tracewarden, et lance `sudo tracewarden hunt`.

## Comment marche l'attaque

Un pare-feu est une liste de qui peut entrer. Ta box en a un aussi, donc celui du PC compte surtout sur le Wi-Fi d'un hôtel, d'une école ou d'un train, et contre une autre machine de chez toi qui aurait été prise.

Un programme malveillant l'éteint pour deux raisons : pour qu'on puisse le joindre de l'extérieur, et parce que la suite est plus facile quand rien ne gêne ([T1686](https://attack.mitre.org/techniques/T1686/)). Plus discret : le laisser allumé, avec une règle de plus.

**En vrai :**

- [Un mineur](https://isc.sans.edu/diary/28520) arrivé en 2022 par une faille de WebLogic : `ufw disable` et `iptables -F` sont parmi les premières commandes de son script.
- [Medusa](https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-071a), un ransomware, ajoute une règle appelée `rdp`, qui laisse n'importe qui atteindre le bureau à distance.

## Comment se défendre

- Laisse-le toujours allumé. Quand quelque chose ne marche pas, autorise ce programme, pas tout.
- Sur un réseau qui n'est pas à toi, dis-le au système : *réseau public* sous Windows.
- Sers-toi d'un compte ordinaire tous les jours : éteindre un pare-feu demande les droits d'administrateur.

**Ce que fait Tracewarden.** Sous Linux, il connaît les commandes qui éteignent firewalld, ufw, nftables et iptables, et regarde toutes les dix secondes lequel est allumé. Sous Windows, il lit ce que le pare-feu écrit dans son journal, et ses réglages dans le registre. Quand un pare-feu
qui était allumé ne l'est plus, il le dit, même s'il a été éteint avant un redémarrage.

`tracewarden audit` dit si tu en as un.

**Ce qu'il ne voit pas :**

- Sous Linux, des règles qu'un programme vide sans commande, pendant que le service tourne encore.
- Une règle qui ouvre un port à un programme : les programmes en ajoutent toute la journée.
- Le pare-feu d'un autre antivirus, sous Windows, et celui de ta box.

## Essayer chez soi

Sur une machine virtuelle :

```sh
sudo systemctl stop firewalld      # TW-NET-028 comes at once
sudo systemctl start firewalld
```

Sous Windows, en administrateur :

```powershell
netsh advfirewall set allprofiles state off
netsh advfirewall set allprofiles state on
```

## Pour aller plus loin

- [MITRE ATT&CK T1686](https://attack.mitre.org/techniques/T1686/)
- [firewalld](https://firewalld.org/documentation/) : les zones et les services
- `docs/adr/0054-the-firewall-that-is-turned-off.md` : ce qui est regardé, et pourquoi
