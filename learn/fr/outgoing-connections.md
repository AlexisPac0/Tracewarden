# Programmes qui vont sur Internet

Pour les alertes TW-NET-004, TW-NET-018, TW-NET-019, TW-NET-020, TW-NET-021 et TW-NET-022.

## Ce qui s'est passé

Un programme de cette machine s'est connecté à une autre, en dehors de ton propre réseau. Presque tous le font ; ceux-ci sont les rares qui n'ont pas de raison de le faire, ou
dont personne ne se porte garant.

| Alerte | Quoi | Quoi en penser |
| --- | --- | --- |
| TW-NET-004 | Un shell ou `awk` est connecté lui-même | Haute : il n'en a jamais besoin, et c'est comme ça qu'on livre une machine |
| TW-NET-021 | Un programme de Windows qui ne sort jamais, comme `RegAsm` ou `cmd` | Haute : autre chose tourne sous son nom |
| TW-NET-022 | PowerShell est connecté, et pas à un site | Moyenne : quelqu'un y tape peut-être depuis ailleurs |
| TW-NET-018 | Un programme ou un script dans un cache, dans les réglages, dans `/tmp` ou dans `Temp`, pour la première fois | Moyenne : les voleurs de mots de passe vivent là, et quelques outils de développeur aussi |
| TW-NET-020 | `ncat`, `socat`, `telnet`, et sous Windows `mshta`, `wscript` ou `rundll32`, pour la première fois | Moyenne : tu connais cet outil ? Alors c'est sans doute toi |
| TW-NET-019 | Un programme que tu as installé dans ton dossier personnel, pour la première fois | Basse, sans notification : Steam, Discord, un éditeur, un outil à toi |

**Était-ce toi ?** Les raisons honnêtes :

- un outil qui en télécharge d'autres et les lance depuis un cache : `uvx`, `npx`, puppeteer, `go run` ;
- une AppImage, qui tourne depuis `/tmp`, ou un installateur sous Windows, qui tourne depuis `Temp` ;
- un script à toi qui utilise `/dev/tcp` pour savoir si un site répond.

Chacun est signalé une fois, même après une mise à jour. Pour un outil qui fait un nouveau dossier à chaque fois, dans `/etc/tracewarden/config.toml` :

```toml
[programs]
allow = ["/home/alice/.cache/uv"]
```

Sous Windows, c'est `C:\ProgramData\Tracewarden\config.toml`, et un chemin se met entre guillemets simples : `allow = ['C:\Users\alice\AppData\Local\Temp\my-tool']`.

**Si ce n'était pas toi**, regarde-le avant de l'arrêter. L'alerte donne le programme, l'adresse et le numéro du processus :

```sh
sudo ss -tnp | grep -v 127.0.0.1             # qui est connecté en ce moment
ps -o user,ppid,lstart,args -p PID           # qui l'a lancé, quand, et sa commande
ls -l --time-style=full-iso FILE             # quand il est arrivé
tracewarden learn persistence                # ce qui le lance, sinon il revient
```

Sous Windows, dans un PowerShell d'administrateur :

```powershell
Get-NetTCPConnection -State Established | Select-Object RemoteAddress, RemotePort, OwningProcess   # qui est connecté en ce moment
Get-CimInstance Win32_Process -Filter "ProcessId=PID" | Select-Object ParentProcessId, CreationDate, CommandLine
Get-Item FILE | Select-Object CreationTime; Get-AuthenticodeSignature FILE   # quand il est arrivé, et qui l'a signé
```

Le processus est souvent déjà terminé. N'envoie le fichier à personne, et fais-le analyser par Sécurité Windows.

Pour TW-NET-004, TW-NET-021, ou si tu ne connais pas le fichier : débranche la machine du réseau, puis change tes mots de passe **depuis un autre appareil**. Ce qu'il a pu lire est
dans `tracewarden learn stolen-secrets`.

## Comment marche l'attaque

Une machine à la maison est derrière une box, et personne ne peut y entrer de dehors. Alors ce qu'un intrus y laisse l'appelle : ça sort, comme n'importe quel navigateur, et
rien ne l'arrête. Il y en a trois sortes :

- un **reverse shell** ([T1059.004](https://attack.mitre.org/techniques/T1059/004/)) : un shell prend ses ordres dans la connexion. Une ligne suffit, et bash sait ouvrir la
  connexion tout seul ;
- un **voleur** ou un **agent** ([T1071](https://attack.mitre.org/techniques/T1071/)) : un petit script, souvent en Python ou en JavaScript, qui arrive avec un paquet ou une fausse
  mise à jour. Il se copie là où personne ne regarde, `~/.config` ou `~/.cache`, envoie ce qu'il trouve, et demande des ordres de temps en temps.

- un **programme vidé** ([T1055.012](https://attack.mitre.org/techniques/T1055/012/)), sous Windows : le voleur lance `RegAsm.exe`, signé par Microsoft, et remplace ce qu'il a en mémoire. La
  liste des processus ne montre rien d'étrange. Ce qu'il fait l'est : celui-là ne va jamais sur Internet.

L'adresse ne dit pas grand-chose : la plupart passent par des serveurs ordinaires, et par le même port que les sites web.

## Comment se défendre

- **Installe depuis les paquets de ton système** plutôt qu'avec une commande trouvée sur une page. Ce que tu lances depuis une page peut faire tout ce que tu peux faire.
- Avec `npm`, `npm config set ignore-scripts true` empêche les paquets de lancer quelque chose pendant leur installation. Quelques-uns en ont besoin : autorise-les un par un.
- Une application dans un [Flatpak](https://docs.flatpak.org/en/latest/sandbox-permissions.html) peut être tenue à l'écart de tes fichiers, et du réseau.
- Pour qu'on te demande avant que chaque programme sorte, il y a [OpenSnitch](https://github.com/evilsocket/opensnitch) sous Linux. Il demande beaucoup au début.
- Sous Windows, laisse le pare-feu allumé. C'est aussi lui qui dit à Tracewarden qui sort.

**Ce que fait Tracewarden :** le noyau le prévient quand un programme demande une connexion, avec le script si c'en est un. Ce qui est connu n'est pas signalé à nouveau, et ce que ton
navigateur visite n'est pas gardé : le journal a une adresse par heure et par programme, au plus. Rien ne sort de cette machine.

Sous Windows, c'est le pare-feu qui l'écrit, et l'alerte arrive jusqu'à une demi-minute plus tard. Il écrit chaque adresse, dans un fichier de 1 Mo au plus, que seuls les administrateurs lisent et qui part avec Tracewarden.

**Ce qu'il ne voit pas :**

- un programme qui se cache dans un autre : un navigateur à qui on dit où aller, ou `curl` dans un script ;
- `python3 -c`, `python3 -m` et `node -e`, où il n'y a pas de fichier : c'est l'interpréteur qui est signalé, et il est connu ;
- un script dans un dossier à toi bien en vue, comme un projet : il est dans le journal, sans alerte ;
- l'UDP, que le DNS et certains sites utilisent ;
- ce qui va vers une machine de ton propre réseau ;
- sous Windows, ce qui tourne dans WSL, une connexion à laquelle personne n'a répondu, et tout si le pare-feu est éteint ou remplacé par un autre.

## Essayer chez soi

Sur ta propre machine. Les deux ne font que joindre un site fait pour les exemples, et ne lui envoient rien de toi :

1. `tracewarden watch` dans un terminal.
2. Un shell qui ouvre une connexion et la ferme : TW-NET-004.

   ```sh
   bash -c 'exec 3<>/dev/tcp/example.com/80'
   ```

3. Un programme honnête là où il ne devrait pas être : TW-NET-018. La deuxième fois, rien : il est connu.

   ```sh
   cp /usr/bin/curl ~/.cache/lab-curl
   ~/.cache/lab-curl -sI https://example.com
   ~/.cache/lab-curl -sI https://example.com
   rm ~/.cache/lab-curl
   ```

Sous Windows, la même chose dans PowerShell, puis attends une demi-minute. Le deuxième essai est TW-NET-022 : 2082 n'est pas un port où l'on navigue.

```powershell
Copy-Item C:\Windows\System32\curl.exe $env:LOCALAPPDATA\Temp\lab-curl.exe
& $env:LOCALAPPDATA\Temp\lab-curl.exe -sI https://example.com
Remove-Item $env:LOCALAPPDATA\Temp\lab-curl.exe
powershell -Command "[Net.Sockets.TcpClient]::new('example.com', 2082).Connected"
```

## Pour aller plus loin

- MITRE ATT&CK : [protocoles applicatifs](https://attack.mitre.org/techniques/T1071/), [protocoles non applicatifs](https://attack.mitre.org/techniques/T1095/)
- [OpenSnitch](https://github.com/evilsocket/opensnitch), un pare-feu qui demande pour chaque programme
- `docs/adr/0039-who-goes-to-the-internet.md` : comment on le sait, et ce qu'on ne sait pas ; `docs/adr/0040-who-goes-to-the-internet-on-windows.md` pour Windows
