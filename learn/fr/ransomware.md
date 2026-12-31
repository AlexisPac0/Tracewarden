# Rançongiciels

Pour les alertes TW-FIL-007 et TW-RSP-005, et pour `tracewarden stopping`, TW-RSP-013.

## Ce qui s'est passé

Au moins 5 fichiers d'un même utilisateur, dont le nom annonce une image, un document ou du texte, contiennent du bruit depuis moins d'une minute : des octets
qu'on ne peut pas distinguer du hasard. Quelqu'un les a chiffrés, ou a écrit par-dessus. L'alerte nomme les programmes et les fichiers.

**Était-ce toi ?** Chiffrer un dossier avec `gpg` ou `openssl` y ressemble en tout point. Si c'est toi, il n'y a rien à faire.

**Si ce n'est pas toi, chaque seconde compte.** Si TW-RSP-005 dit qu'un programme a été mis en pause, ou fermé sur Windows, le pire est arrêté : `tracewarden pauses` le montre, et tu as le
temps de lire. Ensuite, ou si rien n'a été arrêté :

1. **Garde le bouton d'alimentation appuyé jusqu'à ce que la machine soit éteinte.** Un arrêt normal est trop long, et des fichiers sont perdus pendant ce temps.
2. Débranche le disque de sauvegarde, et coupe la machine du réseau : ce qui y est partagé est chiffré aussi.
3. Ne la redémarre pas. Démarre depuis un système sur clé USB, et copie ce qui reste, fichiers chiffrés compris : une clé est parfois trouvée des
   années plus tard.
4. Cherche le nom du rançongiciel sur [No More Ransom](https://www.nomoreransom.org/), fait par les polices de plusieurs pays : il a des outils
   gratuits pour certains.
5. Réinstalle la machine, puis remets tes fichiers depuis une sauvegarde faite avant. Change tes mots de passe depuis un autre appareil : les voleurs copient
   souvent avant de chiffrer.

Payer ne garantit rien, et leur apprend que ça marche avec toi.

Couper le courant efface aussi la mémoire, où la clé est peut-être encore. Si tu sais ce que tu fais, `sudo kill -STOP PID` fige le programme à la
place, et sauve les deux.

## Comment marche l'attaque

Cela ne demande aucun droit particulier : tu peux écrire dans tes fichiers, donc tout ce qui tourne à ton nom aussi
([T1486](https://attack.mitre.org/techniques/T1486/)). Le programme va de dossier en dossier, chiffre chaque fichier avec une clé qu'il envoie ailleurs, ajoute
une fin à son nom, et laisse un mot avec un prix. Il cherche d'abord les sauvegardes, pour les effacer
([T1490](https://attack.mitre.org/techniques/T1490/)).

Sous Linux, il vise surtout les serveurs et les disques réseau. Il entre comme tout le reste : un programme piraté, un mauvais paquet, un service ouvert à internet.

**En vrai :** Linux.Encoder.1, en 2015, est entré par une faille dans des boutiques en ligne, et commençait par les dossiers personnels. En 2021, Qlocker a déplacé les
fichiers de milliers de disques réseau QNAP dans des archives `7z` avec un mot de passe.

## Comment se défendre

- **Une sauvegarde qui n'est pas branchée.** C'est la seule chose qui marche à chaque fois. Un disque USB, une fois par semaine, puis débranché. `restic` et Déjà Dup
  le font bien.
- **Des instantanés**, que seul root peut effacer. Fedora utilise Btrfs, donc un instantané prend une seconde et presque pas de place :

  ```sh
  sudo btrfs subvolume snapshot -r /home "/home/.before-$(date +%F)"    # en faire un
  ls /home/.before-*/alice                                               # tes fichiers comme ils étaient
  sudo btrfs subvolume delete /home/.before-2026-12-01                   # en enlever un vieux
  ```

  Il est sur le même disque : il ne remplace pas une sauvegarde.
- Lance ce en quoi tu n'as pas confiance dans un conteneur ou une machine virtuelle, sans ton dossier personnel dedans.

Pour une sauvegarde qui chiffre les fichiers un par un chaque nuit, dans `/etc/tracewarden/config.toml` :

```toml
[encryption]
allow = ["/usr/bin/gpg"]
```

**Fais arrêter le programme.** Au début, Tracewarden dit seulement ce qu'il aurait arrêté. Il compte les jours sans erreur, et propose d'arrêter pour de vrai au bout de quatorze : **Les arrêter pour de vrai** dans l'application, ou

```sh
sudo tracewarden stopping on ransomware
```

`tracewarden stopping` dit où en est la simulation, et `simulate` à la place de `on` y revient.

Un programme en pause garde tout ce qu'il a en mémoire, la clé aussi. Rien n'est perdu si c'était une erreur : `tracewarden resume PID` le fait continuer, `kill -KILL PID` y met fin.

**Sur Windows**, un programme ne peut pas être mis en pause : il est fermé, et **ce qu'il n'avait pas enregistré est perdu**. Laisse donc passer les deux semaines de simulation. La commande est la même, dans un terminal d'administrateur, sans `sudo`.

S'il ferme un de tes programmes, reviens à la simulation avant de le relancer. Windows peut aussi refuser la première écriture tout seul, mais il faut le lui demander : dans Sécurité Windows, Protection contre les virus et menaces, Gérer la
protection contre les ransomwares, active le **Dispositif d'accès contrôlé aux dossiers**. Un programme que Windows ne connaît pas ne peut plus changer tes documents, et tu autorises ceux en qui tu as confiance.
`tracewarden audit` dit s'il est actif. Pour arrêter le programme que nomme une simulation, dans un terminal d'administrateur, avec le numéro que donne `tracewarden pauses` :

```powershell
Stop-Process -Force -Id PID
```

**Ce que fait Tracewarden :** le noyau le prévient après chaque fichier écrit. Il regarde les 4096 premiers octets de ceux dont le nom dit ce qu'ils sont, et n'en
garde rien. L'alerte arrive moins d'une seconde après le cinquième fichier. Ensuite `tw-act`, qui tourne en
root et ne fait rien d'autre, met en pause le programme qui les a écrits, ou le script qui l'a lancé. Jamais le système, ni ton bureau. Sur Windows l'alerte prend trois secondes, et
le nom du programme vient d'environ 200 de tes propres fichiers, que Windows doit surveiller.

**Ce qu'il ne voit pas :** les archives `7z` avec un mot de passe, comme celles de Qlocker ; un rançongiciel qui laisse le début de chaque fichier intact ; les fichiers dont
tout le nom a changé ; un disque USB, ou un dossier personnel monté à l'ouverture de ta session ; le dossier de Steam, dont les téléchargements ont le même aspect. Un service du système n'est pas mis en pause, seulement signalé.
Sur Windows, le nom est `unknown` quand le programme a changé moins de deux de ces 200 fichiers, et rien n'est fermé.

## Essayer chez soi

Sur ta propre machine, avec des fichiers faits pour ça :

1. `tracewarden watch` dans un terminal.
2. Dans un autre :

   ```sh
   mkdir ~/tw-test && cd ~/tw-test
   for i in 1 2 3 4 5; do head -c 5000 /dev/urandom > "photo$i.jpg"; done
   ```

   TW-FIL-007 tout de suite. Rien n'a été chiffré : du bruit suffit.
3. `tracewarden pauses` : il aurait mis en pause ton propre shell, qui a lancé `head` cinq fois. Si tu le fais arrêter pour de vrai, ce terminal se fige : depuis un autre, `tracewarden resume` et le
   numéro affiché.
4. `cd && rm -r ~/tw-test`.

Sur Windows, dans PowerShell, puis enlève le dossier `tw-test` de tes documents :

```powershell
$folder = New-Item -ItemType Directory "$HOME\Documents\tw-test"
1..5 | ForEach-Object { $noise = New-Object byte[] 5000; (New-Object Random).NextBytes($noise); [IO.File]::WriteAllBytes("$folder\photo$_.jpg", $noise) }
```

## Pour aller plus loin

- [No More Ransom](https://www.nomoreransom.org/), des outils gratuits et des conseils
- [MITRE ATT&CK T1486](https://attack.mitre.org/techniques/T1486/)
- [Comment Qlocker a gagné 350 000 dollars en un mois](https://www.bleepingcomputer.com/news/security/qlocker-ransomware-shuts-down-after-extorting-hundreds-of-qnap-users/)
- `docs/adr/0029-files-turned-to-noise.md` : comment le bruit est mesuré, et comment le contourner
- `docs/adr/0030-pausing-ransomware.md` : qui est mis en pause, et qui ne l'est jamais
- `docs/adr/0066-stopping-for-real.md` : quand arrêter pour de vrai
