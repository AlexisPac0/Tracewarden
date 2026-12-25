# Programmes qui vont sur Internet

Pour les alertes TW-NET-004, TW-NET-018, TW-NET-019 et TW-NET-020.

## Ce qui s'est passé

Un programme de cette machine s'est connecté à une autre, en dehors de ton propre réseau. Presque tous le font ; ceux-ci sont les rares qui n'ont pas de raison de le faire, ou
dont personne ne se porte garant.

| Alerte | Quoi | Quoi en penser |
| --- | --- | --- |
| TW-NET-004 | Un shell ou `awk` est connecté lui-même | Haute : il n'en a jamais besoin, et c'est comme ça qu'on livre une machine |
| TW-NET-018 | Un programme ou un script dans un cache, dans les réglages ou dans `/tmp`, pour la première fois | Moyenne : les voleurs de mots de passe vivent là, et quelques outils de développeur aussi |
| TW-NET-020 | `ncat`, `socat`, `telnet` et leurs semblables, pour la première fois | Moyenne : tu connais cet outil ? Alors c'est sans doute toi |
| TW-NET-019 | Un programme que tu as installé dans ton dossier personnel, pour la première fois | Basse, sans notification : Steam, un éditeur, un outil à toi |

**Était-ce toi ?** Les raisons honnêtes :

- un outil qui en télécharge d'autres et les lance depuis un cache : `uvx`, `npx`, puppeteer, `go run` ;
- une AppImage, qui tourne depuis `/tmp` ;
- un script à toi qui utilise `/dev/tcp` pour savoir si un site répond.

Chacun est signalé une fois, même après une mise à jour. Pour un outil qui fait un nouveau dossier à chaque fois, dans `/etc/tracewarden/config.toml` :

```toml
[programs]
allow = ["/home/alice/.cache/uv"]
```

**Si ce n'était pas toi**, regarde-le avant de l'arrêter. L'alerte donne le programme, l'adresse et le numéro du processus :

```sh
sudo ss -tnp | grep -v 127.0.0.1             # qui est connecté en ce moment
ps -o user,ppid,lstart,args -p PID           # qui l'a lancé, quand, et sa commande
ls -l --time-style=full-iso FILE             # quand il est arrivé
tracewarden learn persistence                # ce qui le lance, sinon il revient
```

Pour TW-NET-004, ou si tu ne connais pas le fichier : débranche la machine du réseau, puis change tes mots de passe **depuis un autre appareil**. Ce qu'il a pu lire est
dans `tracewarden learn stolen-secrets`.

## Comment marche l'attaque

Une machine à la maison est derrière une box, et personne ne peut y entrer de dehors. Alors ce qu'un intrus y laisse l'appelle : ça sort, comme n'importe quel navigateur, et
rien ne l'arrête. Il y en a deux sortes :

- un **reverse shell** ([T1059.004](https://attack.mitre.org/techniques/T1059/004/)) : un shell prend ses ordres dans la connexion. Une ligne suffit, et bash sait ouvrir la
  connexion tout seul ;
- un **voleur** ou un **agent** ([T1071](https://attack.mitre.org/techniques/T1071/)) : un petit script, souvent en Python ou en JavaScript, qui arrive avec un paquet ou une fausse
  mise à jour. Il se copie là où personne ne regarde, `~/.config` ou `~/.cache`, envoie ce qu'il trouve, et demande des ordres de temps en temps.

L'adresse ne dit pas grand-chose : la plupart passent par des serveurs ordinaires, et par le même port que les sites web.

## Comment se défendre

- **Installe depuis les paquets de ton système** plutôt qu'avec une commande trouvée sur une page. Ce que tu lances depuis une page peut faire tout ce que tu peux faire.
- Avec `npm`, `npm config set ignore-scripts true` empêche les paquets de lancer quelque chose pendant leur installation. Quelques-uns en ont besoin : autorise-les un par un.
- Une application dans un [Flatpak](https://docs.flatpak.org/en/latest/sandbox-permissions.html) peut être tenue à l'écart de tes fichiers, et du réseau.
- Pour qu'on te demande avant que chaque programme sorte, il y a [OpenSnitch](https://github.com/evilsocket/opensnitch). Il demande beaucoup au début.

**Ce que fait Tracewarden :** le noyau le prévient quand un programme demande une connexion, avec le script si c'en est un. Ce qui est connu n'est pas signalé à nouveau, et ce que ton
navigateur visite n'est pas gardé : le journal a une adresse par heure et par programme, au plus. Rien ne sort de cette machine.

**Ce qu'il ne voit pas :**

- un programme qui se cache dans un autre : un navigateur à qui on dit où aller, ou `curl` dans un script ;
- `python3 -c`, `python3 -m` et `node -e`, où il n'y a pas de fichier : c'est l'interpréteur qui est signalé, et il est connu ;
- un script dans un dossier à toi bien en vue, comme un projet : il est dans le journal, sans alerte ;
- l'UDP, que le DNS et certains sites utilisent ;
- ce qui va vers une machine de ton propre réseau.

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

## Pour aller plus loin

- MITRE ATT&CK : [protocoles applicatifs](https://attack.mitre.org/techniques/T1071/), [protocoles non applicatifs](https://attack.mitre.org/techniques/T1095/)
- [OpenSnitch](https://github.com/evilsocket/opensnitch), un pare-feu qui demande pour chaque programme
- `docs/adr/0039-who-goes-to-the-internet.md` : comment on le sait, et ce qu'on ne sait pas
