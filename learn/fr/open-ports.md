# Ports ouverts

Pour les alertes TW-NET-002 et TW-NET-017.

## Ce qui s'est passé

Un programme s'est mis à attendre que d'autres se connectent à cette machine, sur un port où on ne l'avait jamais vu. L'alerte nomme le
programme et le port.

| Alerte | Quoi | Quoi en penser |
| --- | --- | --- |
| TW-NET-002 | N'importe quel nouveau programme | Moyenne : souvent un programme que tu viens de lancer ou d'installer |
| TW-NET-017 | Un programme dans `/tmp` ou un dossier du même genre, ou un outil comme `ncat` ; sur Windows, `Temp`, ou PowerShell | Haute : une porte dérobée ressemble à ça |

Sais-tu pourquoi ? Les raisons honnêtes :

- tu as lancé un site sur lequel tu travailles, `python3 -m http.server`, ou un conteneur qui publie un port ;
- tu as installé quelque chose qui partage : KDE Connect, Steam, Syncthing, une imprimante, un jeu avec tes amis ;
- tu as activé SSH ;
- une AppImage : elle tourne depuis `/tmp`, dans un autre dossier à chaque fois.

Il n'y a rien à autoriser : le même programme sur le même port n'est signalé qu'une fois.

**Si tu ne sais pas**, regarde qui c'est :

```sh
sudo tracewarden ports                       # tous les ports, et le programme derrière
sudo ss -tnp 'sport = :4444'                 # qui y est connecté en ce moment
ps -o user,lstart,args -p PID                # qui l'a lancé, quand, et sa commande
```

Sur Windows, dans un terminal d'administrateur :

```powershell
tracewarden ports
Get-NetTCPConnection -LocalPort 4444 | Select-Object State, RemoteAddress, OwningProcess
Get-CimInstance Win32_Process -Filter 'ProcessId = PID' | Select-Object CommandLine, ParentProcessId
```

`System` est Windows lui-même, pour les dossiers partagés (445) ou pour un serveur web qui utilise le sien : `netsh http show servicestate`. `svchost.exe` fait tourner ses services : 7680 partage ses mises à jour. Si tu n'as pas
installé de tunnel, `netsh interface portproxy show all` ne doit rien dire.

Si tu n'en veux pas, arrête-le, puis trouve ce qui l'a lancé, sinon il revient : `systemctl status PID`, `crontab -l`,
`~/.config/autostart`, et `tracewarden learn persistence`.

Si le programme est `unknown`, aucun processus ne tient le port. C'est le noyau lui-même pour un dossier partagé (NFS, sur 2049) ou un VPN.
Sinon un programme se cache, et seul root peut faire ça : éteins la machine, et regarde son disque depuis une autre.

## Comment marche l'attaque

Pour revenir sur une machine, un intrus peut y laisser un programme qui attend. Il s'y connecte, et reçoit une ligne de commande : c'est un
*bind shell*. Une ligne de `ncat` ou de `socat` suffit, et ce sont des outils honnêtes que beaucoup de machines ont.

- [T1571](https://attack.mitre.org/techniques/T1571/) : le port est un numéro qui ne veut rien dire, comme 4444, ou un qui a l'air bien, comme
  443, quoi qu'il y passe.

Plus souvent, personne n'attaque et la porte est ouverte quand même : une base de données, un débogueur ou un site en cours qui écoute tout le
monde, dans un café ou sur le réseau d'une école. N'importe qui sur place le trouve en quelques secondes.

## Comment se défendre

- **N'écoute que cette machine** quand personne d'autre n'a besoin de venir : `127.0.0.1` plutôt que `0.0.0.0`.
  `python3 -m http.server --bind 127.0.0.1`, `docker run -p 127.0.0.1:5432:5432`, pas de `--host` pour Vite.
- **Ferme le pare-feu de ton PC.** Fedora Workstation laisse entrer tout ce qui est au-dessus du port 1024. Pour ne laisser entrer que ce que tu
  choisis :

  ```sh
  firewall-cmd --get-default-zone                   # FedoraWorkstation ?
  sudo firewall-cmd --set-default-zone=public
  sudo firewall-cmd --add-service=kdeconnect --permanent && sudo firewall-cmd --reload     # un dont tu as besoin
  ```

  Partager des fichiers ou un écran sur ton réseau ne marche plus tant que tu ne l'ajoutes pas.
  `sudo firewall-cmd --set-default-zone=FedoraWorkstation` revient en arrière.
- Sur Windows, le pare-feu demande la première fois qu'un programme attend. **Dis non, sauf si d'autres ont besoin de venir**, et dis que ton réseau est public quand tu n'es pas chez toi. Ce que tu as autorisé est dans
  Sécurité Windows, Pare-feu et protection du réseau, Autoriser une application via le pare-feu.
- Sur Debian et Ubuntu : `sudo ufw allow ssh` si tu l'utilises, puis `sudo ufw enable`. Docker contourne `ufw` : utilise `127.0.0.1`.

**Ce que fait Tracewarden :** il lit la liste des ports du système toutes les 2 secondes. Ce qui attendait à son premier démarrage est tenu pour
connu. Il ne sait pas ce que ton pare-feu laisse entrer : un port qu'il signale est peut-être déjà fermé aux autres.

**Ce qu'il ne voit pas :**

- une porte dérobée qui appelle son maître, un *reverse shell*. C'est le cas de la plupart, car aucun pare-feu ne l'arrête ;
- une qui n'a pas de port et lit tous les paquets, comme BPFDoor ;
- un programme déjà connu sur ce port, quoi qu'il y fasse ;
- un nouveau port en UDP, sauf pour les programmes de TW-NET-017.

## Essayer chez soi

Sur ta propre machine :

1. `tracewarden watch` dans un terminal.
2. `python3 -m http.server 8765` dans un autre : TW-NET-002 en moins de 2 secondes, avec `python3` et 8765. Arrête-le avec Ctrl-C.
3. Relance-le : rien, il est connu.
4. `python3 -m http.server --bind 127.0.0.1 8766` : rien, personne d'autre ne peut venir.
5. `ncat -l 8767` (`sudo dnf install nmap-ncat`) : TW-NET-017. Il ne donne de ligne de commande à personne : il affiche seulement ce qu'il
   reçoit. Ctrl-C.

Sur Windows, `py` remplace `python3`, et ceci attend une minute à la place de `ncat` :

```powershell
$door = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, 8767); $door.Start(); Start-Sleep 60; $door.Stop()
```

## Pour aller plus loin

- [MITRE ATT&CK T1571](https://attack.mitre.org/techniques/T1571/)
- [Pourquoi Fedora Workstation laisse ces ports ouverts](https://lwn.net/Articles/626441)
- [BPFDoor, une porte dérobée sans port](https://www.elastic.co/security-labs/a-peek-behind-the-bpfdoor)
- `docs/adr/0024-who-waits-on-a-port.md` : comment on le sait, et ce qu'on ne sait pas ; `docs/adr/0037-who-waits-on-a-port-on-windows.md` pour Windows
