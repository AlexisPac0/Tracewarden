# Programmes suspects

Pour les alertes TW-EXE-002, TW-EXE-003, TW-EXE-004, TW-EXE-005 et TW-EXE-011.

## Ce qui s'est passé

Un programme a démarré, et sa façon de le faire n'est pas ordinaire. `actor.exe` est ce qui l'a lancé, `target.exe` est le programme.

| Alerte | Ce qui s'est passé | Quoi en penser |
| --- | --- | --- |
| TW-EXE-002 | Il tourne en root, et rien ne lui en a donné le droit : ni `sudo`, ni `su` | Critique. Il n'y a presque aucune raison honnête |
| TW-EXE-004 | Un shell répond à une autre machine (`target.remote_ip`) | Critique. Quelqu'un tape des commandes ici |
| TW-EXE-003 | Un document ou un serveur a lancé un shell | Haute. Une macro, ou une faille |
| TW-EXE-011 | Le programme n'a pas de fichier, il n'est qu'en mémoire | Haute. Quelques outils pour conteneurs le font |
| TW-EXE-005 | Le programme est dans `/tmp`, `/var/tmp`, `/dev/shm` ou `/run/user` | Moyenne. Des installateurs, AppImage et `cargo test` le font aussi |

Les raisons honnêtes pour la dernière : tu viens d'ouvrir une AppImage, d'installer quelque chose avec un script, ou de compiler. L'heure
correspond-elle, et connais-tu le programme qui l'a lancé ?

Sinon, regarde avant de l'arrêter :

```sh
ps -o pid,ppid,user,lstart,cmd -p PID          # ce que c'est, et depuis quand (le PID est dans l'événement)
sudo ls -l /proc/PID/exe /proc/PID/cwd         # le vrai fichier, même quand il a été effacé
sudo ss -tnp | grep "pid=PID,"                 # à qui il parle
sudo cp /proc/PID/exe ~/evidence               # gardes-en une copie : cela marche aussi sans fichier
```

**Pour TW-EXE-002 et TW-EXE-004, débranche d'abord le réseau.** Ensuite, change tes mots de passe depuis un autre appareil, et réinstalle la
machine : celui qui a été root a pu tout changer, `ps` compris. `sudo tracewarden verify` dit quels programmes du système ne sont plus ce qu'ils
étaient.

## Comment marche l'attaque

Une attaque est une chaîne de petits programmes. Chaque maillon est ordinaire tout seul ; la façon dont ils se suivent ne l'est pas.

1. **Entrer** ([T1203](https://attack.mitre.org/techniques/T1203/), [T1190](https://attack.mitre.org/techniques/T1190/)) : un document ou une requête fait lancer
   une commande à un programme. LibreOffice ou nginx démarre alors un shell, dont ils n'ont jamais besoin.
2. **Prendre la main** ([T1059.004](https://attack.mitre.org/techniques/T1059/004/)) : un pare-feu arrête ce qui entre, rarement ce qui sort. Alors le shell appelle
   l'attaquant, et prend comme entrée ce qui revient : c'est un *reverse shell*.
3. **Poser les outils** ([T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1620](https://attack.mitre.org/techniques/T1620/)) : dans `/tmp`, où tout le monde peut écrire, ou
   seulement en mémoire, pour ne laisser aucun fichier.
4. **Devenir root** ([T1068](https://attack.mitre.org/techniques/T1068/)) : avec une faille du noyau.

Ce n'est pas réservé aux serveurs des entreprises. *perfctl* infecte des machines Linux depuis des années : il se copie dans `/tmp`, tourne depuis là,
efface son fichier, puis essaie une faille pour devenir root, et mine de la cryptomonnaie quand personne n'est connecté. CVE-2024-1086, une faille du
noyau corrigée en janvier 2024, servait encore à des rançongiciels en 2025.

## Comment se défendre

- **Mets à jour, et redémarre après un nouveau noyau** : `tracewarden audit` dit quand le plus récent n'est pas celui qui tourne. La plupart des
  failles utilisées sont anciennes.
- Ne colle pas un `curl … | sh` trouvé sur une page sans lire ce qu'il fait.
- Laisse les macros de LibreOffice comme elles sont : coupées pour les fichiers que tu n'as pas écrits.
- Pour un outil à toi, clique sur **C'est normal** sous l'alerte, dans l'application, ou lance `sudo tracewarden approve 1234`, avec son numéro : l'alerte revient si son fichier change. Pour tout un dossier, dans `/etc/tracewarden/config.toml` :

  ```toml
  [programs]
  allow = ["/home/alice/Applications", "/home/alice/.rustup"]
  ```

  Cela compte pour ce qu'ils lancent, et pour qui les lance. N'y mets jamais `/tmp`, `bash` ni `python`. Root et les shells pour une autre machine sont
  signalés quoi que dise cette liste.

**Ce que fait Tracewarden :** deux petits programmes à nous, dans le noyau, disent chaque démarrage, même très court. Ce que c'est, où c'est
vraiment, ce qui l'a lancé, et avec quels droits. Le même démarrage est signalé une fois toutes les 10 minutes ; root obtenu, les programmes sans
fichier et les shells pour une autre machine le sont à chaque fois.

**Ce qu'il ne voit pas :**

- un shell derrière un terminal à lui, que les attaquants soigneux ajoutent (`python3 -c 'import pty…'`), ou un qui passe par un tube ;
- une faille dans `sudo` ou `pkexec` eux-mêmes : ils ont le droit de devenir root ;
- un script de `/tmp` donné à `bash` ou à `python3` : le programme est alors `bash` ;
- ce que fait un programme sans en lancer un autre.

## Essayer chez soi

Sur ta propre machine, avec rien de dangereux. `tracewarden watch` dans un terminal ; dans un autre :

1. `cp /usr/bin/true /tmp/tw-test && /tmp/tw-test` : TW-EXE-005.
2. Sans fichier, TW-EXE-011 :

   ```sh
   python3 -c 'import os; f = os.memfd_create("tw-test"); os.write(f, open("/usr/bin/true", "rb").read()); os.execve(f, ["tw-test"], {})'
   ```

3. Un shell pour une autre machine, TW-EXE-004. Ta propre adresse tient sa place, et `exit` est tout ce qu'on lui dit :

   ```sh
   ip=$(hostname -I | cut -d' ' -f1)
   (echo exit | nc -l "$ip" 4444 &) ; sleep 1; bash < "/dev/tcp/$ip/4444"
   ```

   `nc` qui attend sur un port est une alerte à lui tout seul, TW-NET-017.
4. `rm /tmp/tw-test`.

Il n'y a rien à essayer pour TW-EXE-002 : il faut une vraie faille.

## Pour aller plus loin

- [perfctl, par Aqua Nautilus](https://www.aquasec.com/blog/perfctl-a-stealthy-malware-targeting-millions-of-linux-servers/)
- [CVE-2024-1086](https://nvd.nist.gov/vuln/detail/CVE-2024-1086)
- [GTFOBins](https://gtfobins.github.io/) : comment chaque outil ordinaire peut donner un shell
- `docs/adr/0027-which-programs-start.md` : comment les démarrages sont vus, et ce qui ne l'est pas
