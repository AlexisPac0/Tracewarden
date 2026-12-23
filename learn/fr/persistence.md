# Ce qui démarre tout seul

Pour les alertes TW-EXE-008 et TW-EXE-009.

## Ce qui s'est passé

| Alerte | Ce que Tracewarden a vu | Quoi en penser |
| --- | --- | --- |
| TW-EXE-008 | `/etc/ld.so.preload` a été créé ou changé | **Critique.** Les bibliothèques qu'il nomme sont chargées dans tous les programmes, ceux de root compris. Presque aucune machine n'a ce fichier, et les rootkits l'adorent |
| TW-EXE-009 | Un fichier qui démarre quelque chose a été ajouté ou changé : cron, une unité systemd, une règle udev, un script du shell | Installer ou activer un programme fait ça tout le temps. Regarde le chemin : correspond-il à ce que tu viens de faire ? |

Pour le regarder :

```sh
cat PATH                                 # que lance-t-il ? Depuis /tmp, /dev/shm ou un dossier personnel, c'est mauvais
rpm -qf PATH                             # de quel paquet il vient (Debian : dpkg -S PATH)
systemctl cat NAME.service               # une unité entière, avec ce qu'on y a ajouté
systemctl list-timers --all
```

Pour TW-EXE-008, ne te fie pas à ce que la machine montre : la bibliothèque peut cacher des fichiers et des processus à `ls` et à `ps`.
Certains programmes de protection utilisent ce fichier. Si tu n'en connais aucun, coupe le réseau, puis regarde le disque depuis un autre
système, comme une clé USB de démarrage.

## Comment marche l'attaque

Un programme lancé par un intrus s'arrête avec la session, ou quand la machine redémarre. Pour revenir sans entrer de nouveau par effraction, il
le fait démarrer par le système. Il y a des dizaines de façons, et voici les plus utilisées :

- **Cron** ([T1053.003](https://attack.mitre.org/techniques/T1053/003/)) : une ligne qui télécharge et lance un script toutes les quelques
  minutes. Enlevée, elle revient, car le script la réécrit. Kinsing, qui mine de la cryptomonnaie, fait ça.
- **systemd** ([T1543.002](https://attack.mitre.org/techniques/T1543/002/)) : un service au nom banal, ou, plus dur à voir, un petit fichier dans
  `/etc/systemd/system/sshd.service.d/` qui ajoute une commande à un service qui a toujours été là.
- **Les scripts du shell** ([T1546.004](https://attack.mitre.org/techniques/T1546/004/)) : `/etc/profile.d/` se lance à chaque connexion, celle de
  root comprise.
- **udev** : une règle lance une commande en root quand un appareil apparaît, et certains apparaissent à chaque démarrage.

`/etc/ld.so.preload` ([T1574.006](https://attack.mitre.org/techniques/T1574/006/)) va plus loin. La bibliothèque qu'il nomme est dans chaque
programme et peut changer ce qu'il voit. Rocke, un autre mineur, s'en servait pour cacher son propre processus.

## Comment se défendre

- **Root pour le moins de programmes possible** : tous ces fichiers sont à root.
- **Savoir ce qui est normal** : `systemctl list-unit-files --state=enabled` et `ls /etc/cron.*`, une fois, sur une machine saine.
- **Comparer avec les paquets** : `sudo rpm -Va` sur Fedora, `sudo debsums -c` sur Debian et Ubuntu, listent les fichiers installés qui ont changé.
- `tracewarden audit` trouve les fichiers lancés par root que d'autres peuvent changer.

**Ce que fait Tracewarden :** il regarde toutes les 10 secondes, et dit au démarrage ce qui a changé pendant qu'il était arrêté. Un fichier
enlevé ne lève pas d'alerte : c'est dans le journal.

**Ce qu'il ne voit pas :** ce qu'un utilisateur démarre pour lui-même (`~/.bashrc`, `~/.config/systemd/user`, `~/.config/autostart`), les unités
de `/usr/lib/systemd/system`, les tâches `at`, et un script changé sur place qu'une vieille ligne de cron lance déjà.

## Essayer chez soi

Sur ta propre machine, avec des fichiers qui ne font rien :

1. `echo "# test of Tracewarden" | sudo tee /etc/profile.d/tw-test.sh` : un commentaire, une connexion ne lance rien.
2. En moins de 10 secondes, `tracewarden watch` montre TW-EXE-009. Ensuite `sudo rm /etc/profile.d/tw-test.sh`.
3. `sudo touch /etc/ld.so.preload` : vide, il ne charge rien. TW-EXE-008, critique. **Vérifie d'abord que le fichier n'existe pas**, puis
   enlève-le avec `sudo rm /etc/ld.so.preload`. N'écris jamais dedans : une mauvaise ligne peut perturber tous les programmes.

## Pour aller plus loin

- [MITRE ATT&CK TA0003, persistance](https://attack.mitre.org/tactics/TA0003/), toutes les façons de rester
- `man 5 crontab`, `man systemd.unit`, `man ld.so` (la partie FILES)
